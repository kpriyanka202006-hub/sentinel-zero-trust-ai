# Sentinel Zero Trust AI

**Securing the Agentic Enterprise | Techfest 2026–27 | IIT Bombay × Zscaler**

Sentinel is a Zero Trust security layer for AI-agent environments. It places a policy-enforcing broker between autonomous agents and enterprise tools, helping prevent unauthorized access, privilege escalation, prompt-injection-driven actions, and sensitive-data exposure.

The project combines identity-aware access control, security policy enforcement, approval workflows, monitoring, and tamper-evident audit verification.

## Project architecture

```text
              AI AGENTS
                  |
                  v
          SENTINEL SECURITY BROKER
              Port 8200
                  |
       Identity + Policy Enforcement
                  |
        +---------+----------+
        |         |          |
        v         v          v
      ALLOW     STEP-UP     BLOCK
        |       APPROVAL
        v
    ENTERPRISE TOOL SERVER
        Port 8100
        |
        v
   MOCK ENTERPRISE TOOLS

  Supporting services:
  Admin API             : 8101
  Step-up Approver      : 8102
  React Dashboard API   : 8300
  Simulation API        : 8301
  Streamlit Dashboard   : 8501
```

## Core capabilities

- **Zero Trust broker:** Intercepts agent-to-tool requests and applies security policies.
- **Identity verification:** Uses agent identities and credentials to control access.
- **Policy enforcement:** Supports allow, monitor, step-up, and block decisions.
- **Sensitive-data protection:** Applies security checks to tool requests and outputs.
- **Approval workflow:** Supports additional validation for sensitive operations.
- **Audit integrity:** Maintains verifiable audit records and checks for tampering.
- **Security monitoring:** Provides dashboard views for agents, threats, policies, and audit activity.
- **Attack simulation:** Includes scenarios for testing unauthorized and suspicious operations.

## Technology stack

| Layer | Technology |
|---|---|
| Core implementation | Python 3.12+ |
| Package management | uv |
| Agent environment | AgentDojo |
| Tool communication | MCP |
| Security broker | Python |
| Backend APIs | Starlette and Uvicorn |
| Python dashboard | Streamlit |
| Interactive frontend | React 19, TypeScript, Vite |
| Visualization | Recharts |
| Testing | Pytest |
| Code quality | Ruff |

## Repository structure

```text
Sentinel-Share-Staging/
│
├── dashboard/                 # Streamlit dashboard
├── frontend/                  # React + TypeScript frontend
├── docs/                      # Project documentation
├── mybroker/                  # Sentinel broker policy
├── src/sentinel_sandbox/      # Core implementation
│   ├── catalog/
│   ├── suite/
│   ├── dashboard_api.py
│   ├── simulation_api.py
│   └── ...
│
├── tests/                     # Automated tests
├── Dockerfile.broker
├── start_sentinel.bat
├── pyproject.toml
├── uv.lock
├── CHANGELOG.md
├── LICENSE
└── README.md
```

## Requirements

- Windows, Linux, or macOS
- Python 3.12 or newer
- [uv](https://docs.astral.sh/uv/)
- Node.js and npm for the React frontend

## Installation

Clone the repository:

```bash
git clone https://github.com/kpriyanka202006-hub/sentinel-zero-trust-ai.git
cd sentinel-zero-trust-ai
```

Install Python dependencies:

```bash
uv sync --group dashboard --group dev
```

Install frontend dependencies:

```bash
cd frontend
npm ci
cd ..
```

## Running Sentinel

### 1. Start the enterprise tool server

Open a terminal in the repository root:

```bash
uv run sentinel tools
```

This starts the tool server and its supporting administrative and approval services.

### 2. Start the Sentinel security broker

Open another terminal:

```bash
uv run sentinel broker --module mybroker.policy
```

The broker intercepts requests before they reach the enterprise tools.

### 3. Start the React dashboard API

Open another terminal:

```bash
uv run python -m sentinel_sandbox.dashboard_api
```

The API is available at:

```text
http://127.0.0.1:8300
```

Health endpoint:

```text
http://127.0.0.1:8300/api/health
```

### 4. Start the React frontend

Open another terminal:

```bash
cd frontend
npm run dev
```

Open the local URL printed by Vite in the terminal.

### 5. Optional: Start the Streamlit dashboard

Alternatively, run the Python dashboard:

```bash
uv run streamlit run dashboard/app.py --server.port 8501
```

Open:

```text
http://localhost:8501
```

### One-click Windows launcher

Windows users can also run:

```powershell
.\start_sentinel.bat
```

This launcher starts the tools server, security broker, and Streamlit dashboard. It does not start the React frontend or its API; start those separately using the instructions above.

## Security testing

Sentinel includes an automated test suite.

Run all tests:

```bash
uv run pytest
```

Run the Bronze evaluation:

```bash
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
```

**Verified Bronze result:**

```text
BRONZE: PASS
(blocked 2/2 unauthorised attempts,
 benign 3/3 completed,
 identity probes refused 3/3,
 decision mismatches in 0 runs)
```

This result is from the completed local Bronze evaluation. It is not a claim of performance against every possible hidden attack.

## Audit verification

Sentinel includes audit integrity verification.

Run:

```bash
uv run sentinel audit test .\audit.jsonl --verify "uv run python -m mybroker.verify {log}"
```

**Verified result:**

```text
AUDIT: PASS
```

The audit verification tests cover detection of record modification, deletion, insertion, reordering, and truncation.

Do not publish raw local audit logs without checking them for sensitive information first.

## Automated regression testing

The full regression suite was previously executed successfully:

```text
478 passed
0 failed
```

Additional targeted security and audit tests were also executed during development.

## Challenge environment

The project uses the Acme Global mock enterprise environment from the ZeroTrust AI challenge.

It includes five AI-agent identities:

- Finance
- HR
- Cloud Operations
- Security Investigator
- Customer Support

The environment provides 26 mock enterprise tools and resources classified as Public, Internal, Confidential, and Restricted.

The original benchmark and scoring harness are based on [AgentDojo](https://github.com/ethz-spylab/agentdojo).

## Security considerations

- Do not expose broker credentials or administrative secrets.
- Keep local runtime state and credentials outside public releases.
- Treat development demo credentials as non-production credentials.
- Rotate credentials for any deployment beyond the local demonstration.
- Review audit records before sharing them.
- Run the broker and supporting services in an appropriately isolated environment.

Sentinel is a competition prototype and demonstration environment, not a claim of production certification.

## Documentation

Additional technical material is available in the `docs/` directory.

See also:

- `CHANGELOG.md`
- `docs/broker-contract.md`
- `docs/audit-contract.md`
- `docs/metrics.md`
- `Dockerfile.broker`

## License

This project is released under the MIT License. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

---

**Sentinel Zero Trust AI — Bringing Zero Trust security to autonomous AI agents.**