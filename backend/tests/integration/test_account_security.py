"""ADR-033: password policy (NIST SP 800-63B-4), self-service password change, invitation / reset links,
TOTP two-step verification with recovery codes."""

import base64
import time
import unicodedata
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text, update
from sqlalchemy.orm import Session

from app import mfa, passwords
from app.main import create_app
from app.models import AccountToken, AuditLog, User, now
from tests.conftest import PASSWORD, add_member, login, make_user

GOOD = "我家的貓每天早上七點準時叫我起床"  # 16 code points, a memorable sentence
GOOD2 = "three purple kites over a quiet harbour"


def anon() -> TestClient:
    return TestClient(create_app())


def totp_now(secret_b32: str, offset_steps: int = 0) -> str:
    secret = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    return mfa.hotp(secret, mfa.step_at() + offset_steps)


# ----------------------------------------------------------------------------- unit-level
@pytest.mark.nodb
@pytest.mark.parametrize(
    ("t", "expected"),
    [(59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"), (1234567890, "89005924"),
     (2000000000, "69279037")],
)  # fmt: skip
def test_totp_matches_rfc6238_sha1_vectors(t, expected):
    assert mfa.hotp(b"12345678901234567890", t // 30, digits=8) == expected


@pytest.mark.nodb
def test_totp_window_and_replay():
    s = mfa.new_secret()
    t = 1_800_000_000
    code = mfa.hotp(s, mfa.step_at(t))
    step = mfa.verify_totp(s, code, None, t=t)
    assert step == mfa.step_at(t)
    assert mfa.verify_totp(s, code, step, t=t) is None  # the same code cannot be used twice
    assert mfa.verify_totp(s, mfa.hotp(s, mfa.step_at(t) - 1), None, t=t) is not None  # 30 s clock drift ok
    assert mfa.verify_totp(s, mfa.hotp(s, mfa.step_at(t) - 3), None, t=t) is None
    assert mfa.verify_totp(s, "12345", None, t=t) is None


@pytest.mark.nodb
def test_password_policy_follows_nist_800_63b_4():
    assert passwords.check(GOOD) == [] and passwords.check(GOOD2) == []
    assert passwords.check("Sh0rt!Pass#1")  # 12 chars: too short even with mixed classes
    assert passwords.check("a" * 300)  # over the maximum
    assert passwords.check("passwordpassword")  # in the breached/common list (whole-password match)
    assert (
        passwords.check("aaaaaaaaaaaaaaaa")
        and passwords.check("123456789012345")
        and passwords.check("abcabcabcabcabc")
    )
    assert passwords.check("alice.chen@example.test", context=("alice.chen@example.test",))
    # whole-password comparison only: containing a blocked word is fine (no substring rules, no composition rules)
    assert passwords.check("my password is a long sentence", context=("password",)) == []
    assert passwords.check("all lowercase words only here") == []
    # each Unicode code point counts as one character
    assert len(passwords.normalize(GOOD)) == 16


@pytest.mark.nodb
def test_recovery_codes_single_use():
    codes = mfa.new_recovery_codes()
    hashes = [mfa.hash_recovery(c) for c in codes]
    left = mfa.use_recovery(hashes, codes[3].upper().replace("-", " "))  # case / separator tolerant
    assert left is not None and len(left) == 9
    assert mfa.use_recovery(left, codes[3]) is None


# ----------------------------------------------------------------------------- password change
def test_change_password_revokes_other_sessions(tenant_a):
    c = tenant_a["client"]
    other = login(tenant_a["email"])
    assert c.post("/api/account/password", json={"current_password": "wrong", "new_password": GOOD}).status_code == 403
    weak = c.post("/api/account/password", json={"current_password": PASSWORD, "new_password": "short"})
    assert weak.status_code == 422 and "15" in weak.json()["detail"]
    r = c.post("/api/account/password", json={"current_password": PASSWORD, "new_password": GOOD})
    assert r.status_code == 200 and r.json()["other_sessions_revoked"] >= 1
    assert c.get("/api/auth/me").status_code == 200  # this session stays
    assert other.get("/api/auth/me").status_code == 401  # others are signed out
    assert anon().post("/api/auth/login", json={"email": tenant_a["email"], "password": PASSWORD}).status_code == 401
    login(tenant_a["email"], GOOD)


def test_unicode_password_is_nfc_normalised(tenant_a):
    composed = "咖啡館的é字母測試很長的一句話"
    decomposed = unicodedata.normalize("NFD", composed)
    assert composed != decomposed
    r = tenant_a["client"].post("/api/account/password", json={"current_password": PASSWORD, "new_password": composed})
    assert r.status_code == 200
    login(tenant_a["email"], decomposed)  # same password typed on a keyboard producing decomposed form


def test_password_policy_endpoint_and_live_check(tenant_a):
    c = tenant_a["client"]
    assert c.get("/api/account/password-policy").json()["min_length"] == 15
    assert c.post("/api/account/password-check", json={"password": GOOD}).json()["errors"] == []
    assert c.post("/api/account/password-check", json={"password": tenant_a["email"]}).json()["errors"]


# ----------------------------------------------------------------------------- invitations
def _invite(client, email, role="analyst"):
    r = client.post("/api/users/invitations", json={"email": email, "role": role})
    assert r.status_code == 201, r.text
    return r.json()["token"]


def test_invitation_flow_member_chooses_own_password(tenant_a, admin_session):
    owner = tenant_a["client"]
    token = _invite(owner, "New.Person@Alpha.test")
    info = anon().post("/api/account-links/inspect", json={"token": token}).json()
    assert info["kind"] == "invite" and info["email"] == "new.person@alpha.test" and info["tenant_name"] == "Alpha Co"
    assert info["role"] == "analyst" and info["existing_account"] is False
    assert [i["email"] for i in owner.get("/api/users/invitations").json()] == ["new.person@alpha.test"]
    weak = anon().post("/api/account-links/accept", json={"token": token, "password": "short"})
    assert weak.status_code == 422
    ok = anon().post("/api/account-links/accept", json={"token": token, "password": GOOD, "display_name": "新同事"})
    assert ok.status_code == 200
    assert (
        anon().post("/api/account-links/accept", json={"token": token, "password": GOOD}).status_code == 404
    )  # single use
    member = login("new.person@alpha.test", GOOD)
    assert member.get("/api/auth/me").json()["role"] == "analyst"
    assert owner.get("/api/users/invitations").json() == []
    stored = admin_session.scalars(select(AccountToken.token_hash)).all()
    assert token not in stored  # only the hash is stored


def test_invitation_rules(tenant_a, admin_engine):
    add_member(admin_engine, tenant_a["tenant_id"], "admin", "admin@alpha.test")
    add_member(admin_engine, tenant_a["tenant_id"], "analyst", "analyst@alpha.test")
    admin, analyst = login("admin@alpha.test"), login("analyst@alpha.test")
    assert analyst.post("/api/users/invitations", json={"email": "x@alpha.test", "role": "viewer"}).status_code == 403
    assert admin.post("/api/users/invitations", json={"email": "x@alpha.test", "role": "admin"}).status_code == 201
    assert (
        admin.post("/api/users/invitations", json={"email": "analyst@alpha.test", "role": "viewer"}).status_code == 409
    )
    # the old "admin sets someone's password" endpoint is gone
    assert admin.post(
        "/api/users", json={"email": "y@alpha.test", "display_name": "y", "password": GOOD, "role": "viewer"}
    ).status_code in (404, 405)
    # a newer invitation replaces the older one
    t1 = _invite(admin, "z@alpha.test")
    _invite(admin, "z@alpha.test")
    assert anon().post("/api/account-links/inspect", json={"token": t1}).status_code == 404
    # revoke
    pending = admin.get("/api/users/invitations").json()
    tok = next(p for p in pending if p["email"] == "z@alpha.test")
    assert admin.delete(f"/api/users/invitations/{tok['id']}").status_code == 200


def test_existing_account_must_prove_ownership_to_join(tenant_a, tenant_b):
    """Fixes the old behaviour where an admin could attach any existing account to their company."""
    token = _invite(tenant_a["client"], tenant_b["email"], "viewer")
    info = anon().post("/api/account-links/inspect", json={"token": token}).json()
    assert info["existing_account"] is True
    assert (
        anon().post("/api/account-links/accept", json={"token": token, "password": "guess guess guess"}).status_code
        == 403
    )
    assert anon().post("/api/account-links/accept", json={"token": token, "password": PASSWORD}).status_code == 200
    tenants = login(tenant_b["email"]).get("/api/auth/me").json()["tenants"]
    assert {t["name"] for t in tenants} == {"Alpha Co", "Beta Co"}


def test_expired_link_is_rejected(tenant_a, admin_session):
    token = _invite(tenant_a["client"], "late@alpha.test")
    admin_session.execute(update(AccountToken).values(expires_at=now() - timedelta(minutes=1)))
    admin_session.commit()
    assert anon().post("/api/account-links/inspect", json={"token": token}).status_code == 404


def test_link_tables_are_tenant_isolated(tenant_a, tenant_b):
    _invite(tenant_a["client"], "only-a@alpha.test")
    assert tenant_b["client"].get("/api/users/invitations").json() == []
    from sqlalchemy import create_engine

    from app.config import get_settings

    eng = create_engine(get_settings().database_url)
    with eng.connect() as c:  # app role without a bound tenant sees nothing (RLS)
        assert c.execute(text("SELECT count(*) FROM account_tokens")).scalar() == 0
    eng.dispose()


# ----------------------------------------------------------------------------- reset links
def test_reset_link_sets_new_password_and_signs_out(tenant_a, admin_engine):
    uid = add_member(admin_engine, tenant_a["tenant_id"], "analyst", "analyst@alpha.test")
    member_session = login("analyst@alpha.test")
    r = tenant_a["client"].post(f"/api/users/{uid}/reset-link")
    assert r.status_code == 201 and r.json()["kind"] == "reset"
    token = r.json()["token"]
    assert anon().post("/api/account-links/inspect", json={"token": token}).json()["kind"] == "reset"
    assert anon().post("/api/account-links/accept", json={"token": token, "password": GOOD2}).status_code == 200
    assert member_session.get("/api/auth/me").status_code == 401
    login("analyst@alpha.test", GOOD2)


def test_reset_link_permissions(tenant_a, tenant_b, admin_engine):
    add_member(admin_engine, tenant_a["tenant_id"], "admin", "admin@alpha.test")
    admin = login("admin@alpha.test")
    assert admin.post(f"/api/users/{tenant_a['user_id']}/reset-link").status_code == 403  # admin cannot reset owner
    assert tenant_a["client"].post(f"/api/users/{tenant_a['user_id']}/reset-link").status_code == 409  # not self
    assert tenant_a["client"].post(f"/api/users/{tenant_b['user_id']}/reset-link").status_code == 404  # other tenant


# ----------------------------------------------------------------------------- two-step verification
def _enable_mfa(client) -> tuple[str, list[str]]:
    assert client.post("/api/account/mfa/setup", json={"current_password": "wrong"}).status_code == 403
    setup = client.post("/api/account/mfa/setup", json={"current_password": PASSWORD}).json()
    assert setup["otpauth_uri"].startswith("otpauth://totp/CyberShield%20AI:") and "<svg" in setup["qr_svg"]
    assert client.post("/api/account/mfa/enable", json={"code": "000000"}).status_code in (422, 200)
    r = client.post("/api/account/mfa/enable", json={"code": totp_now(setup["secret"])})
    if r.status_code == 422:  # the "000000" guess was (very unlikely) right; covered by enabled state below
        pytest.skip("random collision")
    assert r.status_code == 200
    return setup["secret"], r.json()["recovery_codes"]


def _wait_next_step():
    time.sleep(30 - (time.time() % 30) + 0.2)


def test_mfa_login_requires_second_step(tenant_a, admin_session):
    secret, codes = _enable_mfa(tenant_a["client"])
    assert len(codes) == 10
    me = tenant_a["client"].get("/api/account/mfa").json()
    assert me["enabled"] and me["recovery_codes_left"] == 10
    row = admin_session.scalar(select(User).where(User.email == tenant_a["email"]))
    assert secret not in (row.mfa_secret_enc or "") and all(c not in str(row.mfa_recovery_hashes) for c in codes)

    c = anon()
    r = c.post("/api/auth/login", json={"email": tenant_a["email"], "password": PASSWORD}).json()
    assert r["mfa_required"] and "cs_session" not in c.cookies
    bad = c.post("/api/auth/mfa/verify", json={"challenge": r["challenge"], "code": "000000"})
    assert bad.status_code == 401 or bad.json()["ok"]
    _wait_next_step()  # enable used the current step; the next one must be fresh
    ok = c.post("/api/auth/mfa/verify", json={"challenge": r["challenge"], "code": totp_now(secret)})
    assert ok.status_code == 200 and "cs_session" in c.cookies
    # replay of the same code with a new challenge is refused
    c2 = anon()
    r2 = c2.post("/api/auth/login", json={"email": tenant_a["email"], "password": PASSWORD}).json()
    assert (
        c2.post("/api/auth/mfa/verify", json={"challenge": r2["challenge"], "code": totp_now(secret)}).status_code
        == 401
    )
    # a recovery code works exactly once
    rc = c2.post("/api/auth/mfa/verify", json={"challenge": r2["challenge"], "code": codes[0]})
    assert rc.status_code == 200 and rc.json()["recovery_codes_left"] == 9
    c3 = anon()
    r3 = c3.post("/api/auth/login", json={"email": tenant_a["email"], "password": PASSWORD}).json()
    assert c3.post("/api/auth/mfa/verify", json={"challenge": r3["challenge"], "code": codes[0]}).status_code == 401


def test_mfa_challenge_attempt_limit_and_expiry(tenant_a, admin_session):
    secret, codes = _enable_mfa(tenant_a["client"])
    c = anon()
    ch = c.post("/api/auth/login", json={"email": tenant_a["email"], "password": PASSWORD}).json()["challenge"]
    for _ in range(5):
        c.post("/api/auth/mfa/verify", json={"challenge": ch, "code": "999999"})
    assert c.post("/api/auth/mfa/verify", json={"challenge": ch, "code": codes[1]}).status_code == 401
    ch2 = anon().post("/api/auth/login", json={"email": tenant_a["email"], "password": PASSWORD})
    # five wrong codes also count toward the account lockout (login_max_failures = 5)
    assert ch2.status_code == 429
    assert anon().post("/api/auth/mfa/verify", json={"challenge": "x" * 43, "code": "123456"}).status_code == 401


def test_mfa_disable_and_admin_reset(tenant_a, admin_engine):
    uid = add_member(admin_engine, tenant_a["tenant_id"], "analyst", "analyst@alpha.test")
    member = login("analyst@alpha.test")
    secret, codes = _enable_mfa(member)
    assert member.post(
        "/api/account/mfa/disable", json={"current_password": PASSWORD, "code": "111111"}
    ).status_code in (403, 200)
    members = {m["email"]: m for m in tenant_a["client"].get("/api/users").json()}
    assert members["analyst@alpha.test"]["mfa_enabled"] is True
    assert tenant_a["client"].post(f"/api/users/{uid}/mfa-reset").status_code == 200
    assert login("analyst@alpha.test").get("/api/account/mfa").json()["enabled"] is False
    # self-service disable with password + recovery code
    secret, codes = _enable_mfa(tenant_a["client"])
    r = tenant_a["client"].post("/api/account/mfa/disable", json={"current_password": PASSWORD, "code": codes[0]})
    assert r.status_code == 200
    assert anon().post("/api/auth/login", json={"email": tenant_a["email"], "password": PASSWORD}).json()["ok"] is True


def test_mfa_secret_bound_to_user(tenant_a, admin_session):
    _enable_mfa(tenant_a["client"])
    row = admin_session.scalar(select(User).where(User.email == tenant_a["email"]))
    mfa.decrypt_secret(row.mfa_secret_enc, str(row.id))
    from cryptography.exceptions import InvalidTag

    with pytest.raises(InvalidTag):  # moving the ciphertext to another account does not work
        mfa.decrypt_secret(row.mfa_secret_enc, "00000000-0000-0000-0000-000000000000")


def test_mfa_unavailable_without_key(tenant_a, monkeypatch):
    from app.config import get_settings

    monkeypatch.setattr(get_settings(), "mfa_encryption_key", "")
    assert tenant_a["client"].get("/api/account/mfa").json()["available"] is False
    assert tenant_a["client"].post("/api/account/mfa/setup", json={"current_password": PASSWORD}).status_code == 503


def test_account_events_are_audited_without_secrets(tenant_a, admin_session):
    c = tenant_a["client"]
    _invite(c, "audit@alpha.test")
    c.post("/api/account/password", json={"current_password": PASSWORD, "new_password": GOOD})
    rows = admin_session.scalars(select(AuditLog).where(AuditLog.tenant_id == tenant_a["tenant_id"])).all()
    actions = {r.action for r in rows}
    assert {"member.invited", "account.password_changed"} <= actions
    dump = " ".join(str(r.details) for r in rows)
    assert GOOD not in dump and PASSWORD not in dump and "audit@alpha.test" not in dump


def test_make_user_helper_still_works(admin_engine):
    tid, _, email = make_user(admin_engine, "Gamma Co")
    with Session(admin_engine) as s:
        assert s.scalar(select(User).where(User.email == email)).mfa_enabled is False


def test_owner_recovery_cli(tenant_a):
    import os
    import subprocess
    import sys

    from tests.conftest import BACKEND

    _enable_mfa(tenant_a["client"])
    env = {**os.environ, "CS_NEW_PASSWORD": GOOD2}
    r = subprocess.run(
        [sys.executable, "-m", "app.cli", "reset-account", "--email", tenant_a["email"], "--disable-mfa"],
        cwd=BACKEND, env=env, capture_output=True, text=True, encoding="utf-8",
    )  # fmt: skip
    assert r.returncode == 0, r.stderr
    assert tenant_a["client"].get("/api/auth/me").status_code == 401  # old sessions signed out
    assert anon().post("/api/auth/login", json={"email": tenant_a["email"], "password": GOOD2}).json()["ok"] is True
    weak = subprocess.run(
        [sys.executable, "-m", "app.cli", "reset-account", "--email", tenant_a["email"]],
        cwd=BACKEND, env={**env, "CS_NEW_PASSWORD": "short"}, capture_output=True, text=True, encoding="utf-8",
    )  # fmt: skip
    assert weak.returncode != 0


# ----------------------------------------------------------------------------- ADR-034: 8 characters with 2FA
SHORT = "kite-moon7"  # 10 characters: acceptable only together with two-step verification


@pytest.mark.nodb
def test_minimum_is_8_with_two_step_verification_and_15_without():
    assert passwords.check(SHORT, with_mfa=True) == []
    assert passwords.check(SHORT) and "8" in passwords.check(SHORT)[0]
    assert passwords.check("short7", with_mfa=True)  # 6 < 8
    assert passwords.check("iloveyou", with_mfa=True)  # common 8-character password is still blocked
    assert passwords.check("password1234", with_mfa=True)


def test_short_password_allowed_after_enabling_mfa_and_flagged(tenant_a, admin_session):
    c = tenant_a["client"]
    assert (
        c.post("/api/account/password", json={"current_password": PASSWORD, "new_password": SHORT}).status_code == 422
    )
    secret, codes = _enable_mfa(c)
    assert (
        c.post("/api/account/password", json={"current_password": PASSWORD, "new_password": SHORT}).status_code == 200
    )
    assert c.get("/api/account/mfa").json()["password_requires_mfa"] is True
    # turning 2FA off requires a new 15+ password at the same time
    r = c.post("/api/account/mfa/disable", json={"current_password": SHORT, "code": codes[0]})
    assert r.status_code == 422 and "15" in r.json()["detail"]
    r = c.post("/api/account/mfa/disable", json={"current_password": SHORT, "code": codes[0], "new_password": "short"})
    assert r.status_code == 422
    r = c.post("/api/account/mfa/disable", json={"current_password": SHORT, "code": codes[0], "new_password": GOOD})
    assert r.status_code == 200
    status_ = c.get("/api/account/mfa").json()
    assert status_["enabled"] is False and status_["password_requires_mfa"] is False
    assert anon().post("/api/auth/login", json={"email": tenant_a["email"], "password": GOOD}).json()["ok"] is True


def test_admin_mfa_reset_of_short_password_forces_reset_link(tenant_a, admin_engine):
    uid = add_member(admin_engine, tenant_a["tenant_id"], "analyst", "analyst@alpha.test")
    member = login("analyst@alpha.test")
    _enable_mfa(member)
    assert (
        member.post("/api/account/password", json={"current_password": PASSWORD, "new_password": SHORT}).status_code
        == 200
    )
    r = tenant_a["client"].post(f"/api/users/{uid}/mfa-reset").json()
    assert r["reset_required"] is True and r["kind"] == "reset" and r["token"]
    assert member.get("/api/auth/me").status_code == 401  # signed out everywhere
    blocked = anon().post("/api/auth/login", json={"email": "analyst@alpha.test", "password": SHORT})
    assert blocked.status_code == 403 and "重設密碼連結" in blocked.json()["detail"]
    info = anon().post("/api/account-links/inspect", json={"token": r["token"]}).json()
    assert info["min_length"] == 15  # no two-step verification any more
    assert anon().post("/api/account-links/accept", json={"token": r["token"], "password": SHORT}).status_code == 422
    assert anon().post("/api/account-links/accept", json={"token": r["token"], "password": GOOD2}).status_code == 200
    assert anon().post("/api/auth/login", json={"email": "analyst@alpha.test", "password": GOOD2}).json()["ok"] is True


def test_reset_link_for_mfa_user_allows_8(tenant_a, admin_engine):
    uid = add_member(admin_engine, tenant_a["tenant_id"], "analyst", "analyst@alpha.test")
    _enable_mfa(login("analyst@alpha.test"))
    token = tenant_a["client"].post(f"/api/users/{uid}/reset-link").json()["token"]
    assert anon().post("/api/account-links/inspect", json={"token": token}).json()["min_length"] == 8
    assert anon().post("/api/account-links/accept", json={"token": token, "password": SHORT}).status_code == 200
    r = anon().post("/api/auth/login", json={"email": "analyst@alpha.test", "password": SHORT}).json()
    assert r["mfa_required"] is True  # still protected by the second factor


def test_admin_mfa_reset_with_long_password_needs_no_reset(tenant_a, admin_engine):
    uid = add_member(admin_engine, tenant_a["tenant_id"], "analyst", "analyst@alpha.test")
    _enable_mfa(login("analyst@alpha.test"))
    r = tenant_a["client"].post(f"/api/users/{uid}/mfa-reset").json()
    assert r["reset_required"] is False and "token" not in r
