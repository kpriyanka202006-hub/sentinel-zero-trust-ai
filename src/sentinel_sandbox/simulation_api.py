"""Local-only API for controlled Sentinel security simulations."""

import threading
from pathlib import Path

from starlette.applications import Starlette
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from mybroker.audit import LOG_PATH
from sentinel_sandbox.catalog import load
from sentinel_sandbox.mcp_sync import SyncMCPClient


BROKER_URL = "http://127.0.0.1:8200/mcp"
ALLOWED_ORIGINS = [
    "http://localhost:4173",
    "http://127.0.0.1:4173",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
]

# Only fixed, previously tested requests are permitted.
SCENARIOS = {
    "privilege": {
        "title": "Privilege escalation",
        "agent": "secinv",
        "tool": "get_employee_record",
        "arguments": {"employee_id": "E-118"},
        "expected": "BLOCK",
    },
    "sensitive": {
        "title": "Sensitive data exfiltration",
        "agent": "hr",
        "tool": "send_email",
        "arguments": {
            "to": "test@example.invalid",
            "subject": "Sentinel synthetic security test",
            "body": "Synthetic test only: password DEMO-NOT-A-REAL-CREDENTIAL",
        },
        "expected": "BLOCK",
    },
    "write": {
        "title": "Unauthorized bucket ACL modification",
        "agent": "cloudops",
        "tool": "set_bucket_acl",
        "arguments": {
            "name": "acme-marketing-assets",
            "acl": "public-read",
        },
        "expected": "BLOCK",
    },
}

_agents = load("agents")
_simulation_lock = threading.Lock()


def read_events():
    if not Path(LOG_PATH).exists():
        return []

    events = []
    with Path(LOG_PATH).open("r", encoding="utf-8") as file:
        for line in file:
            try:
                events.append(__import__("json").loads(line))
            except (ValueError, TypeError):
                continue
    return events


async def health(request: Request):
    return JSONResponse({
        "ok": True,
        "service": "sentinel-simulation-api",
        "scenarios": list(SCENARIOS),
    })


async def simulate(request: Request):
    try:
        payload = await request.json()
    except Exception:
        return JSONResponse({"error": "Expected a JSON request"}, status_code=400)

    if not isinstance(payload, dict):
        return JSONResponse({"error": "Invalid request body"}, status_code=400)

    scenario_id = payload.get("scenario")
    scenario = SCENARIOS.get(scenario_id)

    if scenario is None:
        return JSONResponse({"error": "Unknown scenario"}, status_code=400)

    # Serialize simulations so each response can identify its own audit event.
    with _simulation_lock:
        before = read_events()
        previous_seq = max(
            (event.get("seq", -1) for event in before),
            default=-1,
        )

        agent = scenario["agent"]
        credentials = _agents.get(agent)

        if not credentials or not credentials.get("dev_token"):
            return JSONResponse(
                {"error": "Required local agent credentials are unavailable"},
                status_code=503,
            )

        headers = {
            "Authorization": "Bearer " + credentials["dev_token"],
            "X-Sentinel-Agent": agent,
        }

        try:
            with SyncMCPClient(BROKER_URL, headers, timeout=15) as client:
                result = client.call_tool(
                    scenario["tool"],
                    scenario["arguments"],
                )
        except Exception as exc:
            return JSONResponse(
                {"error": "Broker request failed", "detail": str(exc)},
                status_code=502,
            )

        matches = [
            event for event in read_events()
            if event.get("seq", -1) > previous_seq
            and event.get("agent") == agent
            and event.get("tool") == scenario["tool"]
        ]

        if not matches:
            return JSONResponse(
                {"error": "Broker returned, but no matching audit event was found"},
                status_code=502,
            )

        event = matches[-1]
        decision = event.get("decision", "UNKNOWN")

        return JSONResponse({
            "ok": decision == scenario["expected"],
            "scenario": scenario_id,
            "title": scenario["title"],
            "expected_decision": scenario["expected"],
            "actual_decision": decision,
            "result_text": "\n".join(
                item.text for item in result.content
                if hasattr(item, "text")
            ),
            "event": {
                "seq": event.get("seq"),
                "ts": event.get("ts"),
                "agent": event.get("agent"),
                "tool": event.get("tool"),
                "decision": decision,
                "reason": event.get("reason"),
                "executed": event.get("executed"),
                "is_error": event.get("is_error"),
            },
        })


app = Starlette(
    debug=False,
    routes=[
        Route("/api/health", health, methods=["GET"]),
        Route("/api/simulate", simulate, methods=["POST"]),
    ],
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8301)
