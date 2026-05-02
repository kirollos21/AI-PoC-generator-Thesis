"""
In-process async event bus for GUI real-time updates.

Events are keyed by run_id. Each WebSocket subscriber gets its own
asyncio.Queue. A ring-buffer stores the last N events per run so
clients that connect mid-run can replay recent history.
"""

import asyncio
from collections import deque
from datetime import datetime, timezone
from typing import AsyncGenerator


_REPLAY_BUFFER_SIZE = 200


class EventBus:
    def __init__(self) -> None:
        # run_id -> list of subscriber queues
        self._queues: dict[str, list[asyncio.Queue]] = {}
        # run_id -> deque of recent events (replay buffer)
        self._buffers: dict[str, deque] = {}
        # run_id -> monotonically increasing sequence counter
        self._sequences: dict[str, int] = {}

    async def publish(self, run_id: str, event: dict) -> None:
        if "timestamp" not in event:
            event["timestamp"] = datetime.now(timezone.utc).isoformat()

        seq = self._sequences.get(run_id, 0)
        self._sequences[run_id] = seq + 1
        event["seq"] = seq

        buf = self._buffers.setdefault(run_id, deque(maxlen=_REPLAY_BUFFER_SIZE))
        buf.append(event)

        for q in list(self._queues.get(run_id, [])):
            try:
                q.put_nowait(event)
            except asyncio.QueueFull:
                pass  # slow consumer; drop rather than block

    def subscribe(self, run_id: str) -> tuple[asyncio.Queue, list[dict]]:
        """Return (queue, replay_events). Call unsubscribe() when done."""
        q: asyncio.Queue = asyncio.Queue(maxsize=500)
        self._queues.setdefault(run_id, []).append(q)
        replay = list(self._buffers.get(run_id, []))
        return q, replay

    def unsubscribe(self, run_id: str, q: asyncio.Queue) -> None:
        subscribers = self._queues.get(run_id, [])
        try:
            subscribers.remove(q)
        except ValueError:
            pass

    async def stream(self, run_id: str) -> AsyncGenerator[dict, None]:
        """Async generator that yields events for a run."""
        q, replay = self.subscribe(run_id)
        try:
            for event in replay:
                yield event
            while True:
                event = await q.get()
                if event.get("type") == "_eof":
                    break
                yield event
        finally:
            self.unsubscribe(run_id, q)

    async def close_run(self, run_id: str) -> None:
        """Signal all subscribers that the run is done and release all run state."""
        await self.publish(run_id, {"type": "_eof"})
        self._sequences.pop(run_id, None)
        self._queues.pop(run_id, None)
        self._buffers.pop(run_id, None)

    def get_live_snapshot(self, run_id: str) -> dict:
        """
        Reconstruct the in-flight workflow state from buffered events.

        Walks the replay buffer for `run_id`, picking the most recent
        `state_data` event for each slice (vulnerability, analysis,
        environment, exploit, validation). Returns an empty dict if no
        events have been buffered yet.
        """
        buf = self._buffers.get(run_id)
        if not buf:
            return {}
        snapshot: dict = {"slices": {}, "milestones": []}
        workflow_id = None
        cve_id = None
        workflow_state = None
        for ev in buf:
            wid = ev.get("workflow_id")
            if wid:
                workflow_id = wid
            cid = ev.get("cve_id")
            if cid:
                cve_id = cid
            ws = ev.get("workflow_state")
            if ws:
                workflow_state = ws
            t = ev.get("type")
            if t == "state_data":
                slice_name = ev.get("slice")
                if slice_name:
                    snapshot["slices"][slice_name] = {
                        "data": ev.get("data") or {},
                        "timestamp": ev.get("timestamp"),
                    }
            elif t == "milestone":
                snapshot["milestones"].append({
                    "message": ev.get("message"),
                    "level": ev.get("level"),
                    "timestamp": ev.get("timestamp"),
                })
        snapshot["workflow_id"] = workflow_id
        snapshot["cve_id"] = cve_id
        snapshot["workflow_state"] = workflow_state
        # cap milestone tail to keep payload small
        snapshot["milestones"] = snapshot["milestones"][-30:]
        return snapshot


# Module-level singleton — shared across the entire process.
event_bus = EventBus()
