"""
Pipeline Trace — records agentic tool calls, refinement loops, and exploit generation
events for debugging. Writes a markdown file per run when the workflow completes.

Usage:
  - Orchestrator creates trace on workflow start, flushes on cleanup
  - Generator agent and agentic generator record events via record(workflow_id, ...)
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

# Global registry: workflow_id -> PipelineTrace
_traces: Dict[str, "PipelineTrace"] = {}


class PipelineTrace:
    """
    Records exploit generation events for a single workflow run.
    Flushed to a markdown file when the workflow completes.
    """

    def __init__(self, cve_id: str, workflow_id: str):
        self.cve_id = cve_id
        self.workflow_id = workflow_id
        self.events: List[Dict[str, Any]] = []
        self.start_time = datetime.now(timezone.utc)

    def record(self, event_type: str, **kwargs: Any) -> None:
        """Append an event. kwargs are stored as-is (use JSON-serializable values)."""
        self.events.append({
            "ts": datetime.now(timezone.utc).isoformat(),
            "type": event_type,
            **kwargs,
        })

    def flush(self) -> Path:
        """Write trace to file and return the path."""
        # Use project root (parent of src/) so the file is always in a predictable location
        _project_root = Path(__file__).resolve().parent.parent.parent
        out_dir = _project_root / "pipeline_traces"
        out_dir.mkdir(exist_ok=True)
        ts = self.start_time.strftime("%Y%m%d_%H%M%S")
        short_wf = self.workflow_id[:8] if self.workflow_id else "noid"
        filename = f"{self.cve_id}_{ts}_{short_wf}.md"
        path = out_dir / filename

        lines = self._render_markdown()
        path.write_text("\n".join(lines), encoding="utf-8")

        return path

    def _render_markdown(self) -> List[str]:
        lines = [
            f"# Pipeline Trace: {self.cve_id}",
            f"Workflow ID: `{self.workflow_id}`",
            f"Started: {self.start_time.isoformat()}",
            "",
            "---",
            "",
        ]

        # Group events by phase
        agentic_events: List[Dict] = []
        refinement_events: List[Dict] = []
        validation_events: List[Dict] = []
        other_events: List[Dict] = []

        for ev in self.events:
            t = ev.get("type", "")
            if "agentic" in t or t in (
                "agentic_tool_call", "agentic_tool_result", "agentic_session_start",
                "agentic_session_end", "agentic_plateau", "agentic_force_submit",
                "agentic_preflight", "agentic_end_turn",
            ):
                agentic_events.append(ev)
            elif "refinement" in t or t in (
                "refinement_start", "refinement_fallback", "refinement_oneshot",
                "refinement_agentic", "refinement_keeping_previous", "refinement_analysis_context",
            ):
                refinement_events.append(ev)
            elif "validation" in t or t == "validation_result":
                validation_events.append(ev)
            else:
                other_events.append(ev)

        def _fmt_event(ev: Dict) -> List[str]:
            out = []
            ts = ev.get("ts", "")[:19].replace("T", " ")
            t = ev.get("type", "?")
            out.append(f"### [{ts}] {t}")
            for k, v in ev.items():
                if k in ("ts", "type"):
                    continue
                if isinstance(v, str) and len(v) > 500:
                    v = v[:500] + "... [truncated]"
                out.append(f"- **{k}**: {v}")
            out.append("")
            return out

        if agentic_events:
            lines.append("## Agentic Tool Calls & Session Events")
            lines.append("")
            for ev in agentic_events:
                lines.extend(_fmt_event(ev))

        if refinement_events:
            lines.append("## Refinement Loop Events")
            lines.append("")
            for ev in refinement_events:
                lines.extend(_fmt_event(ev))

        if validation_events:
            lines.append("## Validation Events")
            lines.append("")
            for ev in validation_events:
                lines.extend(_fmt_event(ev))

        if other_events:
            lines.append("## Other Events")
            lines.append("")
            for ev in other_events:
                lines.extend(_fmt_event(ev))

        # Append raw event log for programmatic analysis
        lines.append("---")
        lines.append("## Raw Event Log (JSON)")
        lines.append("")
        lines.append("```json")
        for ev in self.events:
            # Truncate long values for readability
            safe = {}
            for k, v in ev.items():
                if isinstance(v, str) and len(v) > 300:
                    safe[k] = v[:300] + "..."
                else:
                    safe[k] = v
            lines.append(json.dumps(safe, default=str))
        lines.append("```")

        return lines


def create_trace(cve_id: str, workflow_id: str) -> PipelineTrace:
    """Create and register a trace for a workflow."""
    t = PipelineTrace(cve_id=cve_id, workflow_id=workflow_id)
    _traces[workflow_id] = t
    return t


def get_trace(workflow_id: str) -> Optional[PipelineTrace]:
    """Get the trace for a workflow, or None."""
    return _traces.get(workflow_id)


def record(workflow_id: str, event_type: str, **kwargs: Any) -> None:
    """Record an event for a workflow. No-op if no trace exists."""
    t = _traces.get(workflow_id)
    if t:
        t.record(event_type, **kwargs)


def flush(workflow_id: str) -> Optional[Path]:
    """Flush trace to file and remove from registry. Returns path or None."""
    t = _traces.pop(workflow_id, None)
    if t:
        return t.flush()
    return None


def flush_all() -> List[Path]:
    """Flush all traces to files. Call on pipeline shutdown so traces are never lost."""
    paths = []
    for wf_id in list(_traces.keys()):
        p = flush(wf_id)
        if p:
            paths.append(p)
    return paths
