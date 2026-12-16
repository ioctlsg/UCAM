"""Camera credential vault: entered once, reused by every audit/apply run.

Design rules, in the spirit of the rest of UCAM:
- credentials live PER CAMERA (brown-field subnets mix installation batches);
- one PUT can store a batch account for a whole IP list, so a batch is keyed
  in exactly once;
- passwords are Fernet-encrypted with VAULT_KEY before they touch Postgres
  and are never returned by any endpoint, ever;
- writes require an interactive login (same policy as endpoint/gate changes),
  every write and delete lands in the audit ledger — with the username only;
- tokens may READ coverage (so agents can tell why a camera would fail) but
  never write the vault: an agent must bring its own credentials.
"""

import ipaddress

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel

from ..db import execute, query
from ..deps import audit, require_scope
from ..vault_crypto import encrypt_password, vault_enabled

router = APIRouter(prefix="/vault", tags=["vault"])

VAULT_COLS = "host(ip) AS ip, username, created_at, updated_at"


def _net(subnet: str) -> str:
    try:
        net = ipaddress.ip_network(subnet.strip(), strict=False)
    except ValueError:
        raise HTTPException(status_code=422, detail=f"'{subnet}' is not a valid CIDR")
    if net.version != 4:
        raise HTTPException(status_code=422, detail="subnet must be IPv4")
    return str(net)


def _require_enabled() -> None:
    if not vault_enabled():
        raise HTTPException(
            status_code=503,
            detail="the credential vault is not configured — set VAULT_KEY to enable saved credentials",
        )


def _human(principal: dict) -> None:
    if principal["type"] != "user":
        raise HTTPException(status_code=403, detail="vault changes require an interactive login")


def candidate_ips(net: str) -> list[str]:
    """Cameras an engine may touch in this /24 (same predicate the jobs target)."""
    return [
        r["ip"]
        for r in query(
            "SELECT host(ip) AS ip FROM ip_assets WHERE alive AND ip <<= %s::cidr"
            " AND camera_vendor IN ('hikvision','axis') ORDER BY ip",
            (net,),
        )
    ]


def store(ips: list[str], username: str, password: str, user_id: int | None,
          only_missing: bool = False) -> int:
    """Encrypt once, upsert per camera. Returns rows written. Callers audit themselves."""
    ciphertext = encrypt_password(password)
    saved = 0
    for ip in ips:
        if only_missing and query(
            "SELECT 1 AS x FROM camera_credentials WHERE ip = %s::inet", (ip,), one=True
        ):
            continue  # never clobber a batch that already has its own saved account
        execute(
            "INSERT INTO camera_credentials (ip, username, password_encrypted, created_by)"
            " VALUES (%s::inet, %s, %s, %s)"
            " ON CONFLICT (ip) DO UPDATE SET username = EXCLUDED.username,"
            " password_encrypted = EXCLUDED.password_encrypted, updated_at = now()",
            (ip, username, ciphertext, user_id),
        )
        saved += 1
    return saved


class VaultBody(BaseModel):
    ips: list[str]
    username: str
    password: str


def job_credentials(body, net: str, principal: dict) -> tuple[str, str]:
    """Resolve what travels to the worker for an audit/apply/enrich job.

    Inline credentials win (agents/tokens keep working unchanged); with
    save_credentials a human can seed the vault for cameras that have none,
    without clobbering cameras that already have their own saved account.
    Without inline credentials the vault must cover at least one candidate,
    and cameras it does not cover fail visibly as NoCredentials.
    """
    if body.camera_username:
        if body.save_credentials:
            if principal["type"] != "user":
                raise HTTPException(status_code=403, detail="saving credentials requires an interactive login")
            if not vault_enabled():
                raise HTTPException(status_code=503, detail="the credential vault is not configured (VAULT_KEY)")
            missing = [ip for ip in candidate_ips(net)
                       if not query("SELECT 1 AS x FROM camera_credentials WHERE ip = %s::inet", (ip,), one=True)]
            if missing:
                store(missing, body.camera_username, body.camera_password or "", principal.get("id"))
                audit(principal["actor"], "vault.set", f"{len(missing)} camera(s) in {net}",
                      f"username '{body.camera_username}' (from run dialog)")
        return body.camera_username, body.camera_password or ""
    if body.save_credentials:
        raise HTTPException(status_code=422, detail="save_credentials needs camera_username/camera_password to save")
    covered = query(
        "SELECT count(*) AS n FROM ip_assets a JOIN camera_credentials cc ON cc.ip = a.ip"
        " WHERE a.alive AND a.ip <<= %s::cidr AND a.camera_vendor IN ('hikvision','axis')",
        (net,), one=True,
    )["n"]
    if covered == 0:
        raise HTTPException(
            status_code=422,
            detail=f"no saved credentials for any selected camera in {net} — enter the account once"
                   " (it can be stored in the vault) or pass camera_username/camera_password",
        )
    return "", ""  # worker resolves one vault row per camera


@router.get("")
def list_credentials(principal: dict = Depends(require_scope("read")), subnet: str | None = Query(None)):
    """Saved cameras: address, username, timestamps. The password is never here."""
    sql = f"SELECT {VAULT_COLS} FROM camera_credentials"
    params: list = []
    if subnet:
        sql += " WHERE ip <<= %s::cidr"
        params.append(_net(subnet))
    sql += " ORDER BY ip LIMIT 1000"
    return query(sql, params)


@router.get("/coverage")
def coverage(subnet: str = Query(...), principal: dict = Depends(require_scope("read"))):
    """How much of a subnet's selected camera set the vault can serve silently."""
    net = _net(subnet)
    row = query(
        "SELECT count(*) AS candidates, count(cc.ip) AS covered,"
        " count(DISTINCT cc.username) AS distinct_users, max(cc.username) AS username"
        " FROM ip_assets a LEFT JOIN camera_credentials cc ON cc.ip = a.ip"
        " WHERE a.alive AND a.ip <<= %s::cidr AND a.camera_vendor IN ('hikvision','axis')",
        (net,),
        one=True,
    )
    return {
        "subnet": net,
        "enabled": vault_enabled(),
        "candidates": row["candidates"],
        "covered": row["covered"],
        "username": row["username"] if row["distinct_users"] in (0, 1) else None,
    }


@router.put("")
def put_credentials(body: VaultBody, principal: dict = Depends(require_scope("syslog_apply"))):
    """Store one account for one camera or a whole batch of IPs (overwrite on re-save)."""
    _require_enabled()
    _human(principal)
    username = body.username.strip()
    if not username or not body.password:
        raise HTTPException(status_code=422, detail="username and password are required")
    if not body.ips or len(body.ips) > 1024:
        raise HTTPException(status_code=422, detail="provide 1..1024 camera IPs")
    clean: list[str] = []
    for raw in body.ips:
        try:
            clean.append(str(ipaddress.ip_address(raw.strip())))
        except ValueError:
            raise HTTPException(status_code=422, detail=f"'{raw}' is not a valid IP address")
    saved = store(sorted(set(clean)), username, body.password, principal.get("id"))
    audit(principal["actor"], "vault.set", f"{saved} camera(s)", f"username '{username}'")
    return {"saved": saved}


@router.delete("/{ip}")
def delete_credential(ip: str, principal: dict = Depends(require_scope("syslog_apply"))):
    _human(principal)
    try:
        addr = str(ipaddress.ip_address(ip.strip()))
    except ValueError:
        raise HTTPException(status_code=422, detail=f"'{ip}' is not a valid IP address")
    row = query("SELECT username FROM camera_credentials WHERE ip = %s::inet", (addr,), one=True)
    if row is None:
        raise HTTPException(status_code=404, detail="no saved credential for this camera")
    execute("DELETE FROM camera_credentials WHERE ip = %s::inet", (addr,))
    audit(principal["actor"], "vault.delete", addr, f"username '{row['username']}'")
    return {"deleted": True}
