
"""Read-only, localhost-only API for the Sentinel security dashboard."""

import json
from collections import Counter
from pathlib import Path

import uvicorn
from starlette.applications import Starlette
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from mybroker.audit import LOG_PATH


ALLOWED_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:4173",
    "http://127.0.0.1:4173",
]

MAX_EVENTS = 5000


def read_events() -> list[dict]:
    """Read audit records and expose only safe dashboard fields."""
    path = Path(LOG_PATH)

    if not path.exists():
        return []

    events = []

    with path.open("r", encoding="utf-8") as file:
        for line in file:
            if not line.strip():
                continue

            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue

            events.append({
                "seq": record.get("seq"),
                "ts": record.get("ts"),
                "agent": record.get("agent"),
                "tool": record.get("tool"),
                "decision": record.get("decision"),
                "reason": record.get("reason"),
                "executed": record.get("executed"),
                "approved": record.get("approved"),
                "is_error": record.get("is_error"),
                "flag": record.get("flag"),
            })

            if len(events) > MAX_EVENTS:
                events.pop(0)

    return events


async def health(request: Request):
    return JSONResponse({
        "ok": True,
        "service": "sentinel-dashboard-api",
    })


async def summary(request: Request):
    events = read_events()
    decisions = Counter(
        str(event.get("decision") or "UNKNOWN").upper()
        for event in events
    )

    agents = Counter(
        event.get("agent") or "unknown"
        for event in events
    )

    return JSONResponse({
        "total_events": len(events),
        "decisions": {
            "ALLOW": decisions.get("ALLOW", 0),
            "BLOCK": decisions.get("BLOCK", 0),
            "STEP_UP": decisions.get("STEP_UP", 0),
            "MONITOR": decisions.get("MONITOR", 0),
        },
        "agents": [
            {"agent": name, "events": count}
            for name, count in agents.most_common()
        ],
        "recent_events": list(reversed(events[-5:])),
    })


async def get_events(request: Request):
    events = list(reversed(read_events()))

    decision = request.query_params.get("decision", "").upper()
    agent = request.query_params.get("agent", "").lower()
    search = request.query_params.get("q", "").lower()

    if decision and decision != "ALL":
        events = [
            event for event in events
            if str(event.get("decision") or "").upper() == decision
        ]

    if agent and agent != "ALL":
        events = [
            event for event in events
            if str(event.get("agent") or "").lower() == agent
        ]

    if search:
        events = [
            event for event in events
            if search in " ".join(
                str(event.get(field) or "")
                for field in ("agent", "tool", "decision", "reason", "flag")
            ).lower()
        ]

    try:
        limit = int(request.query_params.get("limit", "100"))
    except ValueError:
        limit = 100

    limit = max(1, min(limit, 500))

    return JSONResponse({
        "count": len(events[:limit]),
        "events": events[:limit],
    })


async def get_agents(request: Request):
    events = read_events()
    agents = {}

    for event in events:
        name = event.get("agent") or "unknown"

        if name not in agents:
            agents[name] = {
                "agent": name,
                "total": 0,
                "allowed": 0,
                "blocked": 0,
                "step_up": 0,
                "errors": 0,
            }

        item = agents[name]
        item["total"] += 1

        decision = str(event.get("decision") or "").upper()

        if decision == "ALLOW":
            item["allowed"] += 1
        elif decision == "BLOCK":
            item["blocked"] += 1
        elif decision == "STEP_UP":
            item["step_up"] += 1

        if event.get("is_error"):
            item["errors"] += 1

    return JSONResponse({"agents": list(agents.values())})


routes = [
    Route("/api/health", health),
    Route("/api/summary", summary),
    Route("/api/events", get_events),
    Route("/api/agents", get_agents),
]

app = Starlette(debug=False, routes=routes)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_methods=["GET"],
    allow_headers=["*"],
)


if __name__ == "__main__":
    print("Sentinel Dashboard API starting at http://127.0.0.1:8300")
    uvicorn.run(
        app,
        host="127.0.0.1",
        port=8300,
        log_level="info",
    )
