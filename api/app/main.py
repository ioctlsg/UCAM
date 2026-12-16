from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI

from . import db
from .config import settings
from .deps import require_scope
from .routers import assets, auth, ntp, scans, syslog, tokens, vault
from .security import hash_password


def seed_admin() -> None:
    exists = db.query("SELECT id FROM users WHERE username = %s", (settings.ADMIN_USERNAME,), one=True)
    if not exists:
        db.execute(
            "INSERT INTO users (username, password_hash) VALUES (%s, %s) ON CONFLICT (username) DO NOTHING",
            (settings.ADMIN_USERNAME, hash_password(settings.ADMIN_PASSWORD)),
        )
        print(f"Seeded admin user '{settings.ADMIN_USERNAME}' from environment")


@asynccontextmanager
async def lifespan(_: FastAPI):
    db.init_pool()
    seed_admin()
    yield


app = FastAPI(title="UCAM API", version="1.0.0", lifespan=lifespan)

app.include_router(auth.router, prefix="/api")
app.include_router(scans.router, prefix="/api")
app.include_router(assets.router, prefix="/api")
app.include_router(syslog.router, prefix="/api")
app.include_router(ntp.router, prefix="/api")
app.include_router(vault.router, prefix="/api")
app.include_router(tokens.router, prefix="/api")


@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.get("/api/stats", dependencies=[Depends(require_scope("read"))])
def stats():
    return {
        "total_assets": db.query("SELECT count(*) AS n FROM ip_assets", one=True)["n"],
        "alive_assets": db.query("SELECT count(*) AS n FROM ip_assets WHERE alive", one=True)["n"],
        "jobs_running": db.query("SELECT count(*) AS n FROM scan_jobs WHERE status = 'running'", one=True)["n"],
        "jobs_completed": db.query("SELECT count(*) AS n FROM scan_jobs WHERE status = 'completed'", one=True)["n"],
        "last_scan_at": db.query("SELECT max(finished_at) AS t FROM scan_jobs", one=True)["t"],
    }
