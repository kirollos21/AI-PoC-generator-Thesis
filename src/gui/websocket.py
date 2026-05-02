"""
WebSocket endpoint for real-time run event streaming.

Clients connect to /ws/runs/{run_id} and receive a stream of JSON
events until the run completes or the connection drops.
"""

import asyncio
import json

import structlog
from fastapi import WebSocket, WebSocketDisconnect

from src.gui.event_bus import event_bus
from src.gui.run_manager import RunManager

logger = structlog.get_logger(__name__)


async def ws_run_handler(websocket: WebSocket, run_id: str, run_manager: RunManager, after: int = -1) -> None:
    await websocket.accept()

    record = run_manager.get(run_id)
    if not record:
        await websocket.send_text(json.dumps({
            "type": "error",
            "message": f"Run {run_id} not found",
        }))
        await websocket.close()
        return

    # Send current run status immediately so the client can orient itself.
    await websocket.send_text(json.dumps({
        "type": "run_status",
        **record.to_dict(),
    }))

    q, replay = event_bus.subscribe(run_id)
    try:
        # Replay buffered events first
        for event in replay:
            if event.get("type") == "_eof":
                continue
            if after >= 0 and event.get("seq", -1) <= after:
                continue
            await websocket.send_text(json.dumps(event))

        # Stream live events
        while True:
            try:
                event = await asyncio.wait_for(q.get(), timeout=30.0)
            except asyncio.TimeoutError:
                # Send a heartbeat so the client knows we're alive
                try:
                    await websocket.send_text(json.dumps({"type": "heartbeat"}))
                except Exception:
                    break
                continue

            if event.get("type") == "_eof":
                # Run finished — send final status and close
                rec = run_manager.get(run_id)
                if rec:
                    await websocket.send_text(json.dumps({
                        "type": "run_status",
                        **rec.to_dict(),
                    }))
                break

            try:
                await websocket.send_text(json.dumps(event))
            except Exception:
                break

    except WebSocketDisconnect:
        pass
    except Exception as exc:
        logger.error("ws_error", run_id=run_id, error=str(exc))
    finally:
        event_bus.unsubscribe(run_id, q)
        try:
            await websocket.close()
        except Exception:
            pass
