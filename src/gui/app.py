"""
GUI server — standalone FastAPI application.

Launch:
    poetry run uvicorn src.gui.app:app --host 127.0.0.1 --port 3000
"""

import asyncio
import json
import os
import subprocess
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

import structlog
from dotenv import dotenv_values, set_key
from fastapi import Depends, FastAPI, HTTPException, WebSocket
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from src.gui.event_bus import event_bus as _event_bus
from src.gui.run_manager import RunManager
from src.gui.websocket import ws_run_handler

logger = structlog.get_logger(__name__)

_WEB_DIR = Path(__file__).parent / "web"
_STATIC_DIR = _WEB_DIR / "static"
_PROJECT_ROOT = Path(__file__).parents[2]
_ENV_FILE = _PROJECT_ROOT / ".env"

_KEY_VARS: dict[str, str] = {
    "anthropic": "LLM_ANTHROPIC_API_KEY",
    "openai":    "LLM_OPENAI_API_KEY",
}

_POSTGRES_CONTAINER = "postgres-pocgen"

# Tracks the last database setup attempt — read by /api/gui/health.
_db_setup_status: dict = {
    "state":    "idle",   # idle | running | done | error
    "step":     "",
    "error":    None,
    "last_run": None,
}


# ── Helpers ────────────────────────────────────────────────────────────

def _mask_key(val: str) -> str | None:
    if not val:
        return None
    if len(val) <= 8:
        return "***"
    return val[:7] + "…" + val[-4:]


def _pg_cfg() -> dict:
    """Read PostgreSQL connection config from .env with sensible defaults."""
    env = dotenv_values(_ENV_FILE) if _ENV_FILE.exists() else {}
    return {
        "user":     env.get("POSTGRES_USER",     "pocgen"),
        "password": env.get("POSTGRES_PASSWORD", "pocgen_dev_password"),
        "db":       env.get("POSTGRES_DB",       "poc_generator"),
        "port":     int(env.get("POSTGRES_PORT", 5432)),
    }


def _wait_pg_ready(container, user: str, timeout: int = 45) -> None:
    """Block until pg_isready succeeds inside the container or timeout."""
    for _ in range(timeout):
        exit_code, _ = container.exec_run(f"pg_isready -U {user}")
        if exit_code == 0:
            return
        time.sleep(1)
    raise RuntimeError(f"PostgreSQL container not ready after {timeout}s")


def _ensure_database() -> None:
    """
    Synchronous — runs in a thread pool.

    Ensures the postgres-pocgen container exists and is running, then
    applies Alembic migrations to bring the schema up to date.
    """
    import docker as _docker

    cfg = _pg_cfg()

    # ── Step 1: start / create the container ──────────────────────────
    _db_setup_status["step"] = "Starting PostgreSQL container…"
    client = _docker.from_env(timeout=10)

    try:
        container = client.containers.get(_POSTGRES_CONTAINER)
        if container.status != "running":
            logger.info("db_setup_starting_existing_container")
            container.start()
            time.sleep(2)
    except _docker.errors.NotFound:
        logger.info("db_setup_creating_new_container")
        container = client.containers.run(
            "pgvector/pgvector:pg15",
            detach=True,
            name=_POSTGRES_CONTAINER,
            ports={"5432/tcp": cfg["port"]},
            environment={
                "POSTGRES_USER":     cfg["user"],
                "POSTGRES_PASSWORD": cfg["password"],
                "POSTGRES_DB":       cfg["db"],
            },
            restart_policy={"Name": "unless-stopped"},
        )

    # ── Step 2: wait until PostgreSQL accepts connections ─────────────
    _db_setup_status["step"] = "Waiting for PostgreSQL to be ready…"
    _wait_pg_ready(container, cfg["user"])

    # ── Step 3: run Alembic migrations ────────────────────────────────
    _db_setup_status["step"] = "Applying database migrations…"
    result = subprocess.run(
        ["poetry", "run", "alembic", "upgrade", "head"],
        cwd=str(_PROJECT_ROOT),
        capture_output=True,
        text=True,
        timeout=120,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"Alembic migration failed (exit {result.returncode}):\n"
            f"{result.stderr.strip() or result.stdout.strip()}"
        )

    logger.info("db_setup_complete")


async def _run_db_setup() -> None:
    """Async wrapper: run _ensure_database() in a thread and update status."""
    global _db_setup_status
    _db_setup_status = {
        "state":    "running",
        "step":     "Initialising…",
        "error":    None,
        "last_run": datetime.now(timezone.utc).isoformat(),
    }
    try:
        await asyncio.to_thread(_ensure_database)
        _db_setup_status["state"] = "done"
        _db_setup_status["step"]  = "Database ready"
        logger.info("db_setup_succeeded")
    except Exception as exc:
        _db_setup_status["state"] = "error"
        _db_setup_status["error"] = str(exc)
        _db_setup_status["step"]  = "Setup failed"
        logger.error("db_setup_failed", error=str(exc))


# ── Server lifecycle ───────────────────────────────────────────────────

_run_manager: RunManager = None


def get_run_manager() -> RunManager:
    return _run_manager


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _run_manager
    _run_manager = RunManager()
    # Run DB setup in the background so the server is immediately available.
    asyncio.create_task(_run_db_setup())
    logger.info("gui_server_started")
    yield
    logger.info("gui_server_stopped")


app = FastAPI(
    title="CVE Pipeline GUI",
    version="1.0.0",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ── WebSocket ──────────────────────────────────────────────────────────
@app.websocket("/ws/runs/{run_id}")
async def websocket_endpoint(websocket: WebSocket, run_id: str,
                              rm: RunManager = Depends(get_run_manager)):
    try:
        after = int(websocket.query_params.get("after", "-1"))
    except (ValueError, TypeError):
        after = -1
    await ws_run_handler(websocket, run_id, rm, after)


# ── Run submission ─────────────────────────────────────────────────────
@app.post("/api/gui/runs")
async def submit_run(body: dict, rm: RunManager = Depends(get_run_manager)):
    if not body.get("cve_id"):
        raise HTTPException(422, detail="Missing required field: cve_id")
    run_id = await rm.submit(body)
    return {"run_id": run_id}


# ── Run list & details ─────────────────────────────────────────────────
@app.get("/api/gui/runs")
async def list_runs(rm: RunManager = Depends(get_run_manager)):
    return rm.list_runs()


@app.get("/api/gui/runs/{run_id}")
async def get_run(run_id: str, rm: RunManager = Depends(get_run_manager)):
    rec = rm.get(run_id)
    if not rec:
        raise HTTPException(404, detail="Run not found")
    return rec.to_dict()


@app.delete("/api/gui/runs/{run_id}")
async def cancel_run(run_id: str, rm: RunManager = Depends(get_run_manager)):
    ok = await rm.cancel(run_id)
    if not ok:
        raise HTTPException(404, detail="Run not found or already finished")
    return {"cancelled": True}


# ── Report data ────────────────────────────────────────────────────────
@app.get("/api/gui/runs/{run_id}/report")
async def get_report_data(run_id: str, rm: RunManager = Depends(get_run_manager)):
    rec = rm.get(run_id)
    if not rec:
        raise HTTPException(404, detail="Run not found")
    if not rec.report_data_path:
        raise HTTPException(404, detail="Report data not yet available")
    p = Path(rec.report_data_path)
    if not p.exists():
        raise HTTPException(404, detail="Report data file missing on disk")
    try:
        with open(p) as f:
            data = json.load(f)
        return JSONResponse(content=data)
    except Exception as exc:
        raise HTTPException(500, detail=f"Failed to read report: {exc}")


# ── Persisted event log ────────────────────────────────────────────────
@app.get("/api/gui/runs/{run_id}/events")
async def get_run_events(run_id: str, rm: RunManager = Depends(get_run_manager)):
    """Return the persisted event log for a completed/failed/cancelled run."""
    rec = rm.get(run_id)
    if not rec:
        raise HTTPException(404, detail="Run not found")
    events_path = rec.events_path
    if not events_path or not Path(events_path).exists():
        return []
    events = []
    with open(events_path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
                if ev.get("type") not in ("_eof", "heartbeat"):
                    events.append(ev)
            except Exception:
                pass
    return events


# ── Live snapshot (mid-run state) ──────────────────────────────────────
@app.get("/api/gui/runs/{run_id}/live")
async def get_live_snapshot(run_id: str, rm: RunManager = Depends(get_run_manager)):
    """
    Return the in-flight workflow state reconstructed from the event buffer.

    Used by the GUI to populate live insight panels and offer mid-run artifact
    downloads without waiting for the run to complete.
    """
    rec = rm.get(run_id)
    if not rec:
        raise HTTPException(404, detail="Run not found")
    snapshot = _event_bus.get_live_snapshot(run_id)
    snapshot["run_id"] = run_id
    snapshot["status"] = rec.status
    snapshot["cve_id"] = snapshot.get("cve_id") or rec.cve_id
    snapshot["elapsed_seconds"] = rec.elapsed
    return snapshot


# ── Artifact downloads ─────────────────────────────────────────────────
def _live_exploit_code(run_id: str) -> str:
    """Pull the latest in-flight exploit code from the event buffer."""
    snap = _event_bus.get_live_snapshot(run_id)
    sl = (snap.get("slices") or {}).get("exploit") or {}
    return ((sl.get("data") or {}).get("code") or "").strip()


@app.get("/api/gui/runs/{run_id}/artifacts/poc")
async def download_poc(run_id: str, rm: RunManager = Depends(get_run_manager)):
    rec = rm.get(run_id)
    if not rec:
        raise HTTPException(404, detail="Run not found")

    code = ""
    # Prefer the finalized report-data file when available
    if rec.report_data_path and Path(rec.report_data_path).exists():
        try:
            with open(rec.report_data_path) as f:
                data = json.load(f)
            code = (data.get("exploit") or {}).get("code") or ""
        except Exception:
            code = ""

    # Fall back to the in-flight code captured from the event bus
    if not code:
        code = _live_exploit_code(run_id)

    if not code:
        raise HTTPException(404, detail="No PoC code available yet")

    safe_cve = rec.cve_id.replace("/", "_")
    return Response(
        content=code,
        media_type="text/x-python",
        headers={"Content-Disposition": f'attachment; filename="poc_{safe_cve}.py"'},
    )


@app.get("/api/gui/runs/{run_id}/artifacts/env-handle")
async def download_env_handle(run_id: str, rm: RunManager = Depends(get_run_manager)):
    """JSON dump of the current environment handle (works mid-run and after)."""
    rec = rm.get(run_id)
    if not rec:
        raise HTTPException(404, detail="Run not found")
    snap = _event_bus.get_live_snapshot(run_id)
    sl = (snap.get("slices") or {}).get("environment") or {}
    payload = sl.get("data") or {}
    if not payload and rec.report_data_path and Path(rec.report_data_path).exists():
        try:
            with open(rec.report_data_path) as f:
                data = json.load(f)
            payload = data.get("environment_handle") or {}
        except Exception:
            payload = {}
    if not payload:
        raise HTTPException(404, detail="No environment data available yet")
    safe_cve = rec.cve_id.replace("/", "_")
    return Response(
        content=json.dumps(payload, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="env_{safe_cve}.json"'},
    )


@app.get("/api/gui/runs/{run_id}/artifacts/validation-log")
async def download_validation_log(run_id: str, rm: RunManager = Depends(get_run_manager)):
    """Plain-text dump of the most recent validation log."""
    rec = rm.get(run_id)
    if not rec:
        raise HTTPException(404, detail="Run not found")
    snap = _event_bus.get_live_snapshot(run_id)
    sl = (snap.get("slices") or {}).get("validation") or {}
    logs = (sl.get("data") or {}).get("logs_preview") or ""
    if not logs and rec.report_data_path and Path(rec.report_data_path).exists():
        try:
            with open(rec.report_data_path) as f:
                data = json.load(f)
            logs = (data.get("validation_result") or {}).get("logs") or ""
        except Exception:
            logs = ""
    if not logs:
        raise HTTPException(404, detail="No validation log available yet")
    safe_cve = rec.cve_id.replace("/", "_")
    return Response(
        content=logs,
        media_type="text/plain",
        headers={"Content-Disposition": f'attachment; filename="validation_{safe_cve}.log"'},
    )


@app.get("/api/gui/runs/{run_id}/artifacts/report")
async def download_report_md(run_id: str, rm: RunManager = Depends(get_run_manager)):
    rec = rm.get(run_id)
    if not rec:
        raise HTTPException(404, detail="Run not found")
    if not rec.report_path:
        raise HTTPException(404, detail="Report not yet available")
    p = Path(rec.report_path)
    if not p.exists():
        raise HTTPException(404, detail="Report file missing on disk")
    safe_cve = rec.cve_id.replace("/", "_")
    return FileResponse(
        path=str(p),
        filename=f"report_{safe_cve}.md",
        media_type="text/markdown",
    )


# ── Database setup ────────────────────────────────────────────────────
@app.post("/api/gui/db-setup")
async def trigger_db_setup():
    """Manually trigger (or re-trigger) the database setup."""
    if _db_setup_status["state"] == "running":
        return {"message": "Setup already in progress", **_db_setup_status}
    asyncio.create_task(_run_db_setup())
    return {"message": "Database setup started"}


@app.get("/api/gui/db-status")
async def get_db_status():
    return _db_setup_status


# ── Settings (API keys) ────────────────────────────────────────────────
@app.get("/api/gui/settings")
async def get_settings():
    """Return current API key status (masked). Never returns raw key values."""
    env = dotenv_values(_ENV_FILE) if _ENV_FILE.exists() else {}
    result: dict = {}
    for provider, var in _KEY_VARS.items():
        val = env.get(var) or os.environ.get(var, "")
        result[provider] = {
            "set": bool(val),
            "masked": _mask_key(val),
            "var": var,
        }
    return result


@app.post("/api/gui/settings")
async def update_settings(body: dict):
    """Write API keys to .env and reload them into the running process."""
    if not _ENV_FILE.exists():
        _ENV_FILE.touch()

    updated: list[str] = []
    errors: list[str] = []
    for provider, var in _KEY_VARS.items():
        new_val = (body.get(f"{provider}_key") or "").strip()
        if not new_val:
            continue
        try:
            set_key(str(_ENV_FILE), var, new_val)
            os.environ[var] = new_val
            try:
                from src.config.settings import settings as _s
                if provider == "anthropic":
                    _s.llm.anthropic_api_key = new_val
                elif provider == "openai":
                    _s.llm.openai_api_key = new_val
            except Exception:
                pass
            updated.append(var)
        except Exception as exc:
            errors.append(f"{var}: {exc}")

    if errors:
        raise HTTPException(500, detail="; ".join(errors))
    return {"updated": updated}


# ── Health / preflight check ──────────────────────────────────────────
@app.get("/api/gui/health")
async def health_check():
    """
    Check all prerequisites for running the pipeline:
      - Docker daemon reachable
      - PostgreSQL reachable (and whether a setup is in progress)
      - Redis reachable
      - At least one LLM API key configured
    """
    def _check_docker() -> dict:
        try:
            import docker as _docker
            _docker.from_env(timeout=3).ping()
            return {"ok": True, "detail": "Docker daemon is running"}
        except Exception as exc:
            return {"ok": False, "detail": str(exc)}

    def _check_postgres() -> dict:
        import socket
        try:
            cfg = _pg_cfg()
            s = socket.socket()
            s.settimeout(3)
            s.connect(("127.0.0.1", cfg["port"]))
            s.close()
            return {"ok": True, "detail": f"localhost:{cfg['port']}"}
        except Exception as exc:
            return {"ok": False, "detail": str(exc)}

    def _check_redis() -> dict:
        try:
            import redis as _redis
            from src.config.settings import settings as _s
            _redis.Redis(
                host=_s.redis.host,
                port=_s.redis.port,
                password=_s.redis.password or None,
                socket_connect_timeout=3,
                socket_timeout=3,
            ).ping()
            return {"ok": True, "detail": f"{_s.redis.host}:{_s.redis.port}"}
        except Exception as exc:
            return {"ok": False, "detail": str(exc)}

    docker_res, postgres_res, redis_res = await asyncio.gather(
        asyncio.to_thread(_check_docker),
        asyncio.to_thread(_check_postgres),
        asyncio.to_thread(_check_redis),
    )

    env = dotenv_values(_ENV_FILE) if _ENV_FILE.exists() else {}
    key_checks: dict = {}
    for provider, var in _KEY_VARS.items():
        val = env.get(var) or os.environ.get(var, "")
        key_checks[f"{provider}_key"] = {
            "ok": bool(val),
            "detail": "Configured" if val else "Not set",
            "var": var,
        }

    infra_ok = docker_res["ok"] and postgres_res["ok"] and redis_res["ok"]
    any_key_ok = any(v["ok"] for v in key_checks.values())
    return {
        "docker":   docker_res,
        "database": {**postgres_res, "setup": _db_setup_status},
        "redis":    redis_res,
        **key_checks,
        "ready": infra_ok and any_key_ok,
    }


# ── Static assets ──────────────────────────────────────────────────────
if _STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")


# ── SPA catch-all (must be last) ──────────────────────────────────────
@app.get("/{full_path:path}")
async def serve_spa(full_path: str):
    index = _WEB_DIR / "index.html"
    if not index.exists():
        return {"status": "GUI assets not found"}
    return FileResponse(str(index))
