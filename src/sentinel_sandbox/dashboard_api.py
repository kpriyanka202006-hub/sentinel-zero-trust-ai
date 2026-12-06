"""Read-only public demo API for the Sentinel security dashboard."""

import json
import os
from collections import Counter
from pathlib import Path

import uvicorn
from starlette.applications import Starlette
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

DATA_PATH = Path(__file__).with_name("demo_events.json")
MAX_EVENTS = 5000

DEFAULT_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:4173",
    "http://127.0.0.1:4173",
    "https://sentinel-zero-trust-ai.onrender.com",
]

ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.getenv(
        "SENTINEL_ALLOWED_ORIGINS",
        ",".join(DEFAULT_ORIGINS),
    ).split(",")
    if origin.strip()
]


def read_events() -> list[dict]:
    """Read only the sanitized, static demonstration dataset."""
    if not DATA_PATH.exists():
        return []

    try:
        data = json.loads(DATA_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []

    if not isinstance(data, list):
        return []

    required = {
        "seq", "ts", "agent", "tool", "decision", "reason",
        "executed", "approved", "is_error", "flag",
    }

    events = []

    for event in data[-MAX_EVENTS:]:
        if not isinstance(event, dict) or set(event) != required:
            continue

        if event.get("decision") not in {
            "ALLOW", "BLOCK", "STEP_UP", "MONITOR"
        }:
            continue

        events.append(event)

    return events


async def health(request: Request):
    events = read_events()
    return JSONResponse({
        "ok": True,
        "service": "sentinel-dashboard-api",
        "mode": "sanitized-demo-snapshot",
        "data_loaded": bool(events),
    })


async def summary(request: Request):
    events = read_events()

    decisions = Counter(
        event["decision"] for event in events
    )
    agents = Counter(
        event["agent"] for event in events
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
            if event["decision"] == decision
        ]

    if agent and agent != "ALL":
        events = [
            event for event in events
            if event["agent"].lower() == agent
        ]

    if search:
        events = [
            event for event in events
            if search in " ".join(
                str(event.get(field) or "")
                for field in ("agent", "tool", "decision", "reason")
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
        name = event["agent"]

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

        decision = event["decision"]

        if decision == "ALLOW":
            item["allowed"] += 1
        elif decision == "BLOCK":
            item["blocked"] += 1
        elif decision == "STEP_UP":
            item["step_up"] += 1

        if event["is_error"]:
            item["errors"] += 1

    return JSONResponse({"agents": list(agents.values())})


routes = [
    Route("/api/health", health, methods=["GET"]),
    Route("/api/summary", summary, methods=["GET"]),
    Route("/api/events", get_events, methods=["GET"]),
    Route("/api/agents", get_agents, methods=["GET"]),
]

app = Starlette(debug=False, routes=routes)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_methods=["GET"],
    allow_headers=["Accept", "Content-Type"],
)


if __name__ == "__main__":
    port = int(os.getenv("PORT", "8300"))
    uvicorn.run(
        app,
        host="0.0.0.0",
        port=port,
        log_level="info",
    )
