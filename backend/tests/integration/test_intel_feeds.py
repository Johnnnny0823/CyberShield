"""ADR-038: real threat intel (165 fraud domains) — provenance, read-only, and "no match" is never "safe"."""

from datetime import timedelta

import pytest
from sqlalchemy import create_engine, text, update

from app.config import get_settings
from app.intel_feeds import import_tw165
from app.models import IntelFeed, now

CSV = (
    "﻿民國年月,網域,網站性質,法律依據,聲請單位\n"
    "11509,fake-invest-tw.example,金融保險,詐欺犯罪危害防制條例第42條,刑事警察局\n"
    "11510,www.shop-discount.example,電子商務,詐欺犯罪危害防制條例第42條,刑事警察局\n"
    "11510,https://fake-invest-tw.example/,金融保險,詐欺犯罪危害防制條例第42條,刑事警察局\n"
).encode()


def _import(admin_session):
    r = import_tw165(admin_session, CSV)
    admin_session.commit()
    return r


def test_import_dedupes_and_records_provenance(admin_session):
    r = _import(admin_session)
    assert r == {"feed": "tw165", "domains": 2, "latest_period": "11510"}
    f = admin_session.get(IntelFeed, "tw165")
    assert f.sha256 and "政府資料開放授權條款" in f.license and f.source_url.endswith("176455")
    with pytest.raises(ValueError):
        import_tw165(admin_session, b"a,b\n1,2\n")


def test_listed_domain_is_a_confirmed_high_finding(tenant_a, admin_session):
    _import(admin_session)
    a = (
        tenant_a["client"]
        .post("/api/analyses/message", json={"text": "限時投資機會 https://fake-invest-tw.example/join 立即加入"})
        .json()
    )
    hit = next(f for f in a["findings"] if f["rule_id"] == "INTEL-TW165-DOMAIN")
    assert hit["severity"] == "high" and hit["confidence"] == "confirmed"
    detail = tenant_a["client"].get(f"/api/findings/{hit['id']}").json()
    assert "警政署" in detail["evidence"][0]["detail"] or "警政署" in detail["description"]
    # www. and scheme variants in the feed are normalised
    b = (
        tenant_a["client"]
        .post("/api/analyses/message", json={"text": "特價 http://www.shop-discount.example/a"})
        .json()
    )
    assert any(f["rule_id"] == "INTEL-TW165-DOMAIN" for f in b["findings"])


def test_missing_or_stale_feed_is_stated_not_hidden(tenant_a, admin_session):
    c = tenant_a["client"]
    a = c.post("/api/analyses/message", json={"text": "請看 https://unknown-site.example/"}).json()
    assert any("尚未匯入" in x and "不代表" in x for x in a["summary"]["limitations"])
    _import(admin_session)
    b = c.post("/api/analyses/message", json={"text": "請看 https://unknown-site.example/"}).json()
    assert not any("165" in x for x in b["summary"]["limitations"])  # fresh feed, no warning
    admin_session.execute(update(IntelFeed).values(retrieved_at=now() - timedelta(days=60)))
    admin_session.commit()
    s = c.post("/api/analyses/message", json={"text": "請看 https://unknown-site.example/"}).json()
    assert any("天未更新" in x for x in s["summary"]["limitations"])


def test_app_role_cannot_modify_intel(admin_session):
    _import(admin_session)
    eng = create_engine(get_settings().database_url)
    with eng.connect() as c:
        assert c.execute(text("SELECT count(*) FROM intel_domains")).scalar() == 2
        for stmt in ("DELETE FROM intel_domains", "UPDATE intel_feeds SET rows = 0"):
            with pytest.raises(Exception, match="permission denied"):
                c.execute(text(stmt))
            c.rollback()
    eng.dispose()
