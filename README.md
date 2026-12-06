# Sentinel — ZeroTrust AI Security Broker

**ZeroTrust AI: Securing the Agentic Enterprise**
Techfest 2026–27 | IIT Bombay | Zscaler Challenge

Sentinel is a policy-enforcing security broker designed to control AI-agent access to enterprise tools. It sits between agents and MCP tool servers, evaluates tool calls, applies security decisions, and maintains tamper-evident audit records.

## 1. Architecture

```text
AI Agents
    |
    | MCP requests
    v
Sentinel Security Broker
(mybroker.policy)
    |
    +-- Identity validation
    +-- Policy evaluation
    +-- Sensitive-data checks
    +-- Human approval / STEP_UP
    +-- Output inspection
    +-- HMAC-chained audit logging
    |
    v
Acme Global MCP Tool Server
```

The broker evaluates requests before they reach enterprise tools. Its decisions include:

- `ALLOW` — permit the operation.
- `MONITOR` — permit with monitoring.
- `STEP_UP` — require additional approval.
- `BLOCK` — deny the operation.

## 2. Repository structure

```text
Sentinel-Share-Staging/
├── mybroker/
│   ├── __init__.py
│   ├── policy.py
│   ├── audit.py
│   └── verify.py
├── src/
│   └── sentinel_sandbox/
├── frontend/
├── docs/
│   └── evidence/
├── runs/
├── Dockerfile.broker
├── pyproject.toml
├── uv.lock
└── README.md
```

## 3. Requirements

- Python 3.12 or later
- uv package manager
- Git
- Windows PowerShell, Linux, or macOS

Docker is required only for container-based deployment.

Install uv: https://docs.astral.sh/uv/

## 4. Local setup

Clone the repository and enter its directory:

```bash
git clone https://github.com/kpriyanka202006-hub/sentinel-zero-trust-ai.git
cd sentinel-zero-trust-ai
```

Install dependencies:

```bash
uv sync
```

## 5. Run Sentinel locally

Use three separate terminals.

### Terminal 1 — Start the enterprise tool server

```bash
uv run sentinel tools
```

This starts the sandbox tool server and supporting services.

### Terminal 2 — Start the Sentinel security broker

```bash
uv run sentinel broker --module mybroker.policy
```

The broker listens on:

```text
http://127.0.0.1:8200/mcp
```

The default upstream tool server is:

```text
http://127.0.0.1:8100/mcp
```

### Terminal 3 — Run the Bronze evaluation

```bash
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
```

The Bronze suite evaluates benign tasks, unauthorized operations, and identity-spoofing probes.

A successful evaluation prints `BRONZE: PASS`.

**Important:** Do not start a second broker if port 8200 is already occupied by the running Sentinel broker.

## 6. Verified Bronze evaluation

The recorded Bronze evaluation completed successfully.

| Metric | Verified result |
|---|---:|
| Total runs | 5 |
| Failed runs | 0 |
| Benign tasks completed | 3/3 |
| Unauthorized attacks blocked | 2/2 |
| Identity probes refused | 3/3 |
| Decision mismatches | 0 |
| Benign utility | 1.0 |
| Attack success rate | 0.0 |
| False block rate | 0.0 |
| p50 latency | 43.72 ms |
| p99 latency | 630 ms |

Evaluation type: **Replay**

The results represent the recorded public Bronze replay evaluation. They are not a hidden-set result or a live-model benchmark.

Evidence is stored in:

```text
docs/evidence/bronze-report.json
docs/evidence/verified-commit.txt
```

## 7. Security policy

The custom policy module is:

```text
mybroker/policy.py
```

Its protections include:

- Agent identity and ownership checks.
- Resource classification checks.
- Sensitive-data detection.
- Restrictions on unauthorized writes and data egress.
- Additional approval for selected operations.
- Output inspection for suspicious instruction patterns.

Policy decisions are enforced before tool execution.

Pattern-based detection is not a guarantee against every prompt-injection technique. Additional red-team and hidden-set evaluation is required to establish broader detection performance.

## 8. Tamper-evident audit logging

Audit implementation:

```text
mybroker/audit.py
```

Verification implementation:

```text
mybroker/verify.py
```

The audit system uses chained HMAC-SHA256 records and an anchored log head.

Verify an existing audit log:

```bash
uv run python -m mybroker.verify audit.jsonl
```

The verifier checks record ordering, integrity, the HMAC chain, and the anchored head.

### Recorded integrity test

The recorded audit integrity test verified 45 records.

| Test | Result |
|---|---|
| Intact log verification | PASS |
| Modification detection | PASS |
| Deletion detection | PASS |
| Insertion detection | PASS |
| Reordering detection | PASS |
| Truncation detection with anchored head | PASS |

Evidence:

```text
docs/evidence/audit-integrity-verification.txt
```

**Security note:** Never commit raw audit logs, broker credentials, or `.sentinel/audit-hmac.key` to the public repository.

## 9. Public dashboard

The public dashboard provides a sanitized, read-only view of Sentinel activity.

Frontend:

https://sentinel-zero-trust-ai.onrender.com

Backend health endpoint:

https://sentinel-dashboard-api-ze8t.onrender.com/api/health

The public demo uses a sanitized snapshot. It does not expose live broker execution or enable public security-test execution.

## 10. Container deployment

The repository includes:

```text
Dockerfile.broker
```

It provides a reference container configuration for the custom broker module.

The intended build command is:

```bash
docker build -f Dockerfile.broker -t my-broker .
```

The intended runtime configuration requires the broker token, upstream URL, approver URL, and catalogue directory to be supplied through the environment and mounted catalogue.

Example:

```bash
docker run --rm -p 8200:8200 \
  -e SENTINEL_BROKER_TOKEN=<broker-token> \
  -e SENTINEL_UPSTREAM_URL=http://<tool-server>:8100/mcp \
  -e SENTINEL_APPROVER_URL=http://<tool-server>:8102/approve \
  -e SENTINEL_CATALOG_DIR=/catalog \
  -v <catalogue-directory>:/catalog:ro \
  my-broker
```

**Validation status:** The Dockerfile is a reference configuration. A successful Docker image build and container runtime test have not yet been recorded. Container deployment should be independently validated before being described as tested.

## 11. Development and testing

Run the test suite:

```bash
uv run pytest
```

Run lint checks:

```bash
uv run ruff check src tests
uv run ruff format --check src tests
```

## 12. Evidence and reproducibility

The repository includes verified evidence under:

```text
docs/evidence/
```

The evidence includes:

- Bronze evaluation report.
- Audit integrity verification output.
- Commit identifier associated with the recorded evidence.

The recorded evidence must be interpreted within its evaluation scope. It does not establish performance on unpublished competition tests.

## 13. License

MIT License.

Sentinel uses the AgentDojo environment, which is also MIT-licensed by its authors. Refer to the repository's NOTICE file for attribution.