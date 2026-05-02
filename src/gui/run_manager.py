"""
Run manager for GUI-initiated pipeline runs.

Each submitted run gets a stable `run_id` (UUID). The run manager
launches `AutonomousPipeline` as a background asyncio task, tracks
status, and provides lookups for the WebSocket and REST handlers.
"""

import asyncio
import os
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path


def _read_env_file_token() -> str | None:
    """Read GITHUB_TOKEN from the project .env file as a last-resort fallback."""
    try:
        from dotenv import dotenv_values
        env = dotenv_values(Path(__file__).parents[2] / ".env")
        return env.get("GITHUB_TOKEN") or None
    except Exception:
        return None
from typing import Any, Optional

import structlog

from src.gui.event_bus import event_bus

logger = structlog.get_logger(__name__)


@dataclass
class RunRecord:
    run_id: str
    cve_id: str
    config: dict[str, Any]

    status: str = "initializing"   # initializing | running | completed | failed | cancelled
    error: Optional[str] = None
    workflow_id: Optional[str] = None
    report_path: Optional[str] = None
    report_data_path: Optional[str] = None

    started_at: float = field(default_factory=time.time)
    completed_at: Optional[float] = None

    @property
    def elapsed(self) -> float:
        end = self.completed_at or time.time()
        return round(end - self.started_at, 1)

    def to_dict(self) -> dict:
        return {
            "run_id": self.run_id,
            "cve_id": self.cve_id,
            "status": self.status,
            "error": self.error,
            "workflow_id": self.workflow_id,
            "report_path": self.report_path,
            "report_data_path": self.report_data_path,
            "started_at": datetime.fromtimestamp(self.started_at, tz=timezone.utc).isoformat(),
            "completed_at": (
                datetime.fromtimestamp(self.completed_at, tz=timezone.utc).isoformat()
                if self.completed_at else None
            ),
            "elapsed_seconds": self.elapsed,
            "config": {
                k: v for k, v in self.config.items()
                if k not in ("github_token",)  # don't expose secrets
            },
        }


class RunManager:
    """
    Manages background pipeline runs launched from the GUI.

    Runs are stored in-memory. Historical runs (those with a report data file
    on disk) are discovered at startup by scanning the reports directory.
    """

    def __init__(self, reports_dir: Path | None = None) -> None:
        self.runs: dict[str, RunRecord] = {}
        self._tasks: dict[str, asyncio.Task] = {}
        self.reports_dir = reports_dir or Path("reports")
        self._load_historical_runs()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    async def submit(self, config: dict[str, Any]) -> str:
        """Submit a new run. Returns run_id."""
        run_id = str(uuid.uuid4())
        record = RunRecord(
            run_id=run_id,
            cve_id=config["cve_id"],
            config=config,
        )
        self.runs[run_id] = record

        await event_bus.publish(run_id, {
            "type": "run_queued",
            "run_id": run_id,
            "cve_id": config["cve_id"],
            "message": "Pipeline starting…",
        })

        task = asyncio.create_task(self._run(run_id, record, config))
        self._tasks[run_id] = task
        return run_id

    async def cancel(self, run_id: str) -> bool:
        task = self._tasks.get(run_id)
        if task and not task.done():
            task.cancel()
            rec = self.runs.get(run_id)
            if rec:
                rec.status = "cancelled"
                rec.completed_at = time.time()
            # Publish the cancellation signal; the _run() finally block will call
            # event_bus.close_run() once the task actually stops, so we don't do it here.
            await event_bus.publish(run_id, {"type": "run_cancelled", "run_id": run_id})
            return True
        return False

    def get(self, run_id: str) -> Optional[RunRecord]:
        return self.runs.get(run_id)

    def list_runs(self) -> list[dict]:
        return [r.to_dict() for r in sorted(
            self.runs.values(), key=lambda r: r.started_at, reverse=True
        )]

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    async def _run(self, run_id: str, record: RunRecord, config: dict) -> None:
        from autonomous_pipeline import AutonomousPipeline
        from src.config.settings import settings

        pipeline = None
        _saved: dict = {}
        try:
            # Temporarily apply per-run overrides to the global settings object.
            # All mutations are recorded in _saved and restored in the finally block.
            # Safe for a single-user localhost tool.
            provider = config.get("llm_provider", "anthropic")

            # Provider (controls which SDK agents initialise)
            _saved["primary_provider"] = settings.llm.primary_provider
            settings.llm.primary_provider = provider

            # Model name for the chosen provider
            if provider == "anthropic" and config.get("anthropic_model"):
                _saved["anthropic_model"] = settings.llm.anthropic_model
                settings.llm.anthropic_model = config["anthropic_model"]
            elif provider == "openai" and config.get("openai_model"):
                _saved["openai_model"] = settings.llm.openai_model
                settings.llm.openai_model = config["openai_model"]

            # Refinement / feedback loop iteration caps
            if config.get("max_refinement_iterations") is not None:
                _saved["max_refinement_iterations"] = settings.validation.max_refinement_iterations
                settings.validation.max_refinement_iterations = int(config["max_refinement_iterations"])
            if config.get("feedback_max_iterations") is not None:
                _saved["feedback_max_iterations"] = settings.validation.feedback_max_iterations
                settings.validation.feedback_max_iterations = int(config["feedback_max_iterations"])

            pipeline = AutonomousPipeline(
                enable_feedback_loop=config.get("enable_feedback_loop", True),
                llm_provider=provider,
                skip_validation=config.get("skip_validation", False),
                target_url=config.get("target_url", "http://localhost:8080"),
                github_token=(
                    config.get("github_token")
                    or os.environ.get("GITHUB_TOKEN")
                    or _read_env_file_token()
                ),
            )

            record.status = "initializing"
            await event_bus.publish(run_id, {
                "type": "phase_started",
                "run_id": run_id,
                "phase": "initializing",
                "message": "Starting pipeline…",
            })

            # Emit individual agent-init milestones so the user sees progress
            # during the 5–10 s initialization window.
            async def _init_with_progress():
                steps = [
                    "Connecting to Redis & database…",
                    "Starting scraper agent…",
                    "Starting analyzer agent…",
                    "Starting generator agent…",
                    "Starting orchestrator…",
                    "Starting validator & reporter…",
                ]
                # Publish the first few steps with small delays so the feed
                # shows movement; initialize() is running concurrently.
                init_task = asyncio.create_task(pipeline.initialize())
                for i, msg in enumerate(steps):
                    if init_task.done():
                        break
                    await event_bus.publish(run_id, {
                        "type": "milestone",
                        "run_id": run_id,
                        "level": "info",
                        "message": msg,
                    })
                    await asyncio.sleep(1.5)
                # Wait for actual initialization to complete
                await init_task

            await _init_with_progress()

            record.status = "running"
            await event_bus.publish(run_id, {
                "type": "milestone",
                "run_id": run_id,
                "level": "info",
                "message": "All agents ready — starting workflow…",
            })

            result = await pipeline.run(
                config["cve_id"],
                timeout=config.get("timeout", 1800),
                gui_run_id=run_id,
            )

            # workflow_id may be absent on timeout — fall back to the pipeline's attribute
            record.workflow_id = result.get("workflow_id") or (
                pipeline.current_workflow_id if pipeline else None
            )
            if result.get("success"):
                record.status = "completed"
                record.report_path = self._find_report_file(
                    record.workflow_id, suffix=".md"
                )
                record.report_data_path = self._find_report_file(
                    record.workflow_id, suffix="_data.json"
                )
            else:
                record.status = "failed"
                record.error = result.get("error", "Unknown error")
                # Even on failure, check if the reporter managed to write a partial report
                if record.workflow_id:
                    record.report_path = self._find_report_file(
                        record.workflow_id, suffix=".md"
                    )
                    record.report_data_path = self._find_report_file(
                        record.workflow_id, suffix="_data.json"
                    )
                await event_bus.publish(run_id, {
                    "type": "run_failed",
                    "run_id": run_id,
                    "message": f"Pipeline failed: {record.error}",
                })

        except asyncio.CancelledError:
            record.status = "cancelled"

        except Exception as exc:
            record.status = "failed"
            record.error = str(exc)
            logger.error("gui_run_failed", run_id=run_id, error=str(exc))
            try:
                await event_bus.publish(run_id, {
                    "type": "run_failed",
                    "run_id": run_id,
                    "message": f"Pipeline error: {record.error}",
                })
            except Exception:
                pass

        except BaseException as exc:
            # Catches SystemExit and other non-Exception base exceptions so the
            # run is never left stuck in "running" state.
            record.status = "failed"
            record.error = f"{type(exc).__name__}: {exc}"
            logger.error("gui_run_base_exception", run_id=run_id, error=record.error)
            try:
                await event_bus.publish(run_id, {
                    "type": "run_failed",
                    "run_id": run_id,
                    "message": f"Pipeline aborted: {record.error}",
                })
            except Exception:
                pass
            raise  # re-raise so the event loop logs it

        finally:
            record.completed_at = time.time()
            self._tasks.pop(run_id, None)
            try:
                from src.config.settings import settings as s
                _llm_keys = {"anthropic_model", "openai_model", "primary_provider"}
                _validation_keys = {"max_refinement_iterations", "feedback_max_iterations"}
                for k, v in _saved.items():
                    if k in _llm_keys:
                        setattr(s.llm, k, v)
                    elif k in _validation_keys:
                        setattr(s.validation, k, v)
            except Exception:
                pass
            if pipeline:
                try:
                    await pipeline.shutdown()
                except Exception as _se:
                    logger.warning("pipeline_shutdown_failed", run_id=run_id, error=str(_se))
            await event_bus.close_run(run_id)

    def _find_report_file(self, workflow_id: str, suffix: str) -> Optional[str]:
        if not workflow_id:
            return None
        for p in self.reports_dir.glob(f"{workflow_id}*{suffix}"):
            return str(p)
        return None

    def _load_historical_runs(self) -> None:
        """Populate self.runs from existing _data.json files on disk."""
        import json as _json
        if not self.reports_dir.exists():
            return
        for data_file in sorted(self.reports_dir.glob("*_data.json")):
            try:
                with open(data_file) as f:
                    wdata = _json.load(f)
                wid = wdata.get("workflow_id", data_file.stem)
                cve_id = wdata.get("cve_id", "unknown")
                # Use file mtime as a proxy for completion time
                mtime = data_file.stat().st_mtime
                rec = RunRecord(
                    run_id=wid,  # use workflow_id as run_id for historical entries
                    cve_id=cve_id,
                    config={"cve_id": cve_id},
                    status="completed",
                    workflow_id=wid,
                    started_at=mtime - 60,  # rough estimate
                    completed_at=mtime,
                    report_data_path=str(data_file),
                )
                md = data_file.with_suffix("").with_suffix("").with_name(
                    data_file.name.replace("_data.json", ".md")
                )
                if not md.exists():
                    # fallback: search for matching .md
                    matches = list(self.reports_dir.glob(f"{wid}*.md"))
                    if matches:
                        md = matches[0]
                if md.exists():
                    rec.report_path = str(md)
                if wid not in self.runs:
                    self.runs[wid] = rec
            except Exception:
                pass
