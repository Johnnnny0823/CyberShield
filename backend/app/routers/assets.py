import uuid
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit
from app.analyzers.exposure.scope import Scope
from app.config import get_settings
from app.db import get_db
from app.deps import Ctx, current_ctx, not_found, writer
from app.models import Asset, now

router = APIRouter(prefix="/api/assets", tags=["assets"])

AssetType = Literal[
    "domain", "web_app", "repository", "server", "saas", "email_account", "ai_skill", "mcp_server", "other"
]


class AssetIn(BaseModel):
    type: AssetType
    name: str = Field(min_length=1, max_length=300)
    description: str = Field(default="", max_length=5000)
    criticality: int = Field(default=2, ge=1, le=4)
    exposure: Literal["internet", "internal", "unknown"] = "unknown"
    owner: str = Field(default="", max_length=200)
    workspace_path: str = Field(default="", max_length=1000)


class AssetPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=300)
    description: str | None = Field(default=None, max_length=5000)
    criticality: int | None = Field(default=None, ge=1, le=4)
    exposure: Literal["internet", "internal", "unknown"] | None = None
    owner: str | None = Field(default=None, max_length=200)
    workspace_path: str | None = Field(default=None, max_length=1000)


class AuthorizeIn(BaseModel):
    scope: str = Field(min_length=5, max_length=2000, description="授權範圍說明，例如：本公司自有 repo，僅本地靜態掃描")
    attest: bool = Field(description="確認此資產為本企業所有或已取得明確授權")


def to_dict(a: Asset) -> dict:
    return {
        "id": str(a.id),
        "type": a.type,
        "name": a.name,
        "description": a.description,
        "criticality": a.criticality,
        "exposure": a.exposure,
        "owner": a.owner,
        "authorized": a.authorized,
        "authorized_at": a.authorized_at.isoformat() if a.authorized_at else None,
        "authorization_scope": a.authorization_scope,
        # what the exposure import will accept, as read from the free-text scope (empty = no IP / host recognised)
        "authorization_targets": Scope(a.authorization_scope).describe() if a.authorized else "",
        "workspace_path": a.workspace_path,
        "data_origin": a.data_origin,
        "created_at": a.created_at.isoformat(),
    }


def validate_workspace(path: str) -> str:
    """A local workspace must resolve inside an admin-configured root (no traversal / symlink escape)."""
    if not path:
        return ""
    roots = get_settings().workspace_roots
    if not roots:
        raise HTTPException(422, "伺服器未設定允許掃描的工作區根目錄（CS_SCAN_WORKSPACE_ROOTS）")
    resolved = Path(path).resolve()
    if not any(resolved == r or r in resolved.parents for r in roots):
        raise HTTPException(422, "工作區路徑不在允許的根目錄內")
    if not resolved.is_dir():
        raise HTTPException(422, "工作區路徑不存在或不是資料夾")
    return str(resolved)


def get_asset(db: Session, ctx: Ctx, asset_id: uuid.UUID) -> Asset:
    asset = db.scalar(select(Asset).where(Asset.id == asset_id, Asset.tenant_id == ctx.tenant_id))
    if asset is None:
        raise not_found()
    return asset


@router.get("")
def list_assets(ctx: Ctx = Depends(current_ctx), db: Session = Depends(get_db)):
    rows = db.scalars(select(Asset).where(Asset.tenant_id == ctx.tenant_id).order_by(Asset.created_at.desc())).all()
    return [to_dict(a) for a in rows]


@router.post("", status_code=201)
def create_asset(body: AssetIn, ctx: Ctx = Depends(writer("analyst")), db: Session = Depends(get_db)):
    asset = Asset(tenant_id=ctx.tenant_id, **body.model_dump(exclude={"workspace_path"}))
    asset.workspace_path = validate_workspace(body.workspace_path)
    db.add(asset)
    db.flush()
    audit.record(
        db,
        "asset.create",
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user.id,
        target_type="asset",
        target_id=asset.id,
        details={"name": asset.name, "type": asset.type},
        ip=ctx.ip,
    )
    db.commit()
    return to_dict(asset)


@router.get("/{asset_id}")
def read_asset(asset_id: uuid.UUID, ctx: Ctx = Depends(current_ctx), db: Session = Depends(get_db)):
    return to_dict(get_asset(db, ctx, asset_id))


@router.patch("/{asset_id}")
def update_asset(
    asset_id: uuid.UUID, body: AssetPatch, ctx: Ctx = Depends(writer("analyst")), db: Session = Depends(get_db)
):
    asset = get_asset(db, ctx, asset_id)
    changes = body.model_dump(exclude_unset=True)
    if "workspace_path" in changes:
        changes["workspace_path"] = validate_workspace(changes["workspace_path"] or "")
        if changes["workspace_path"] != asset.workspace_path:
            # Changing what is scanned invalidates the authorization.
            asset.authorized, asset.authorized_at, asset.authorized_by = False, None, None
    for k, v in changes.items():
        setattr(asset, k, v)
    audit.record(
        db,
        "asset.update",
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user.id,
        target_type="asset",
        target_id=asset.id,
        details={"fields": sorted(changes)},
        ip=ctx.ip,
    )
    db.commit()
    return to_dict(asset)


class ScopePreviewIn(BaseModel):
    scope: str = Field(max_length=2000)


@router.post("/scope-preview")
def scope_preview(body: ScopePreviewIn, ctx: Ctx = Depends(writer("admin"))):
    """What an authorization text would allow for report imports. Pure parsing: nothing is stored or contacted."""
    s = Scope(body.scope)
    return {"targets": s.describe(), "empty": s.empty}


@router.post("/{asset_id}/authorize")
def authorize_asset(
    asset_id: uuid.UUID, body: AuthorizeIn, ctx: Ctx = Depends(writer("admin")), db: Session = Depends(get_db)
):
    if not body.attest:
        raise HTTPException(422, "必須確認擁有或已取得授權")
    asset = get_asset(db, ctx, asset_id)
    # Re-authorizing replaces the current scope; the earlier one stays in the hash-chained audit log.
    previous = asset.authorization_scope if asset.authorized else None
    asset.authorized, asset.authorized_by, asset.authorized_at = True, ctx.user.id, now()
    asset.authorization_scope = body.scope
    details = {"scope": body.scope, "targets": Scope(body.scope).describe()}
    if previous is not None:
        details["previous_scope"] = previous
    audit.record(
        db,
        "asset.reauthorize" if previous is not None else "asset.authorize",
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user.id,
        target_type="asset",
        target_id=asset.id,
        details=details,
        ip=ctx.ip,
    )
    db.commit()
    return to_dict(asset)


@router.delete("/{asset_id}", status_code=204)
def delete_asset(asset_id: uuid.UUID, ctx: Ctx = Depends(writer("admin")), db: Session = Depends(get_db)):
    asset = get_asset(db, ctx, asset_id)
    audit.record(
        db,
        "asset.delete",
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user.id,
        target_type="asset",
        target_id=asset.id,
        details={"name": asset.name},
        ip=ctx.ip,
    )
    db.delete(asset)
    db.commit()
