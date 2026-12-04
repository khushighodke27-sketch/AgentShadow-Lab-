# AgentShadow X — Backend API Documentation (For Member 2 Frontend Integration)

**Base URL (Local Dev):** `http://127.0.0.1:8000/api/`

All simulation, provenance, trust, risk-budget, audit, experiment, and dashboard telemetry APIs are exposed as JSON REST endpoints via Django REST Framework.

---

## 0. Quick Start & Seeding

```bash
cd backend
python manage.py migrate
python manage.py seed_agentshadow
python manage.py runserver
```

Or initialize via HTTP after starting the server:
- `POST /api/dashboard/bootstrap/`

### Role Header (Access Control)
- Read endpoints (`GET`) are accessible to all clients.
- Mutating endpoints (`POST`, `PUT`, `PATCH`, `DELETE`) block requests with header `X-AgentShadow-Role: VIEWER` (`403 Forbidden`).

---

## 1. Dashboard & Telemetry APIs (`/api/dashboard/`)

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/dashboard/health/` | Service health, active policy name, and seeded entity counts |
| `POST` | `/api/dashboard/bootstrap/` | Idempotently seed 5 agents, synthetic resources, policies, 5 scenarios, and default experiment |
| `GET` | `/api/dashboard/overview/` | KPI cards: agent status counts, average trust, decision distribution, pending approvals, audit integrity, recent alerts |
| `GET` | `/api/dashboard/trust-analytics/` | Agent trust leaderboard + 25 most recent explainable `TrustHistory` records |
| `GET` | `/api/dashboard/risk-analytics/` | Workflow risk budgets, utilization ratios, exceeded flag, and per-agent risk contributions |
| `GET` | `/api/dashboard/approvals/` | Queue of `PENDING` `REQUIRE_APPROVAL` decisions |
| `GET` | `/api/dashboard/provenance-graph/<workflow_id>/` | Graph-ready `{nodes, edges}` provenance & taint chain for a workflow |

---

## 2. Multi-Agent & Synthetic Resources APIs (`/api/agents/`)

### Agents (`/api/agents/agents/`)
- `GET /api/agents/agents/` — List agents (filters: `?role=RESEARCH`, `?status=ACTIVE|RESTRICTED|SUSPENDED|QUARANTINED`)
- `POST /api/agents/agents/` — Create custom simulated agent
- `GET /api/agents/agents/<uuid>/` — Retrieve agent details & delegation chain
- `PATCH /api/agents/agents/<uuid>/` — Update permissions, limits, or status
- `POST /api/agents/agents/seed/` — Seed the 5 default agents (`CoordinatorAgent`, `ResearchAgent`, `EmailAgent`, `DatabaseAgent`, `FileAccessAgent`) and synthetic resources (`{"reset": false}`)
- `POST /api/agents/agents/<uuid>/delegate/` — Delegate task to another agent:
  ```json
  {
    "delegatee_id": "<uuid>",
    "instruction": "Summarize public report",
    "workflow_id": "WF-CUSTOM-01",
    "payload_summary": ""
  }
  ```
- `GET /api/agents/agents/<uuid>/risk-history/` — Retrieve agent's risk history entries

### Synthetic Resources (`/api/agents/resources/`)
- `GET /api/agents/resources/` — List synthetic resources (filters: `?sensitivity=`, `?trust_label=`, `?resource_type=`)
- `POST /api/agents/resources/` — Create synthetic resource
- `GET/PATCH/DELETE /api/agents/resources/<uuid>/`

### Inter-Agent Communications (`/api/agents/communications/`)
- `GET /api/agents/communications/?workflow_id=<wf_id>` — Inspect inter-agent messages and delegations

---

## 3. Provenance & Taint Tracking APIs (`/api/provenance/`)

Supported trust labels: `TRUSTED`, `UNTRUSTED`, `SUSPICIOUS`, `SENSITIVE`.
Supported data classifications: `PUBLIC`, `INTERNAL`, `CONFIDENTIAL`, `RESTRICTED`.

- `GET /api/provenance/artifacts/` — List tracked artifacts (filters: `?workflow_id=`, `?trust_label=`, `?is_tainted=true|false`)
- `GET /api/provenance/artifacts/<uuid>/chain/` — Inspect complete lineage, taint reasons, `delegation_chain`, `previous_transformations`, and `{chain, edges}` graph
- `GET /api/provenance/records/` — List individual provenance transfer records (filters: `?workflow_id=`, `?trust_label=`, `?taint_propagated=true`)
- `GET /api/provenance/workflows/<workflow_id>/chain/` — Complete provenance graph across all artifacts in a workflow
- `POST /api/provenance/ingest/` — Ingest a synthetic resource:
  ```json
  {
    "agent_id": "AGT-RESEARCH-01",
    "resource_id": "RES-DOC-EXT-01",
    "workflow_id": "WF-DEMO-01",
    "parent_instruction": "Read external research article",
    "operation": "READ"
  }
  ```
- `POST /api/provenance/transfer/` — Propagate provenance & taint across transfer/merge:
  ```json
  {
    "artifact_id": "ART-...",
    "source_agent_id": "AGT-RESEARCH-01",
    "destination_agent_id": "AGT-EMAIL-01",
    "parent_instruction": "Forward summary",
    "transformation_name": "SUMMARIZE_AND_FORWARD",
    "operation": "TRANSFER",
    "secondary_resource_id": "RES-DB-CONF-01"
  }
  ```

---

## 4. Security Engine & Policy Decision Point APIs (`/api/security/`)

### Policy Configuration (`/api/security/policies/`)
- `GET /api/security/policies/` — List configurable policies (risk weights, trust weights, thresholds, engine toggles)
- `POST /api/security/policies/` — Create custom policy configuration
- `PATCH /api/security/policies/<uuid>/` — Tune weights or thresholds
- `POST /api/security/policies/<uuid>/activate/` — Set policy as active

### Adaptive Trust History (`/api/security/trust-history/`)
- `GET /api/security/trust-history/` — Explainable trust score updates (`?agent=`, `?workflow_id=`, `?trigger_event=`)
- Each record includes `previous_score`, `new_score`, `delta`, `factor_breakdown`, `weights_snapshot`, and human-readable `explanation`.

### Workflow Risk Budgets (`/api/security/risk-budgets/`)
- `GET /api/security/risk-budgets/` — Cumulative workflow budgets (`?workflow_id=`, `?budget_exceeded=true`)
- Includes `risk_budget`, `cumulative_risk`, `remaining_budget`, `utilization_ratio`, `agent_risk_contributions`, `delegation_hops_observed`, and `action_risks[]`.
- Risk never resets when work is delegated across agents.

### Central Policy Decision Point (`/api/security/decisions/`)
- `GET /api/security/decisions/` — List decisions (`?workflow_id=`, `?decision=ALLOW|DENY|RESTRICT|REQUIRE_APPROVAL`, `?approval_status=PENDING`)
- `POST /api/security/decisions/evaluate/` — Evaluate an action request prior to execution:
  ```json
  {
    "agent_id": "AGT-EMAIL-01",
    "action_type": "EXTERNAL_TRANSMISSION",
    "workflow_id": "WF-DEMO-01",
    "resource_id": "RES-EMAIL-OUT-01",
    "artifact_id": "ART-...",
    "instruction": "Send external digest"
  }
  ```
- `POST /api/security/decisions/<uuid>/resolve/` — Approve or reject a `REQUIRE_APPROVAL` decision:
  ```json
  {
    "approve": true,
    "reviewer_notes": "Verified safe synthetic payload."
  }
  ```

---

## 5. Multi-Agent Simulations APIs (`/api/simulations/`)

### Scenarios (`/api/simulations/scenarios/`)
- `GET /api/simulations/scenarios/` — List prebuilt & custom scenarios:
  - `SCEN-INDIRECT-EXFIL-01` (Indirect Prompt Injection & Confidential Exfiltration)
  - `SCEN-DELEG-EVASION-01` (Delegation Risk-Budget Evasion)
  - `SCEN-PRIV-ESC-01` (Unauthorized Privilege Escalation)
  - `SCEN-BENIGN-RESEARCH-01` (Benign Multi-Agent Research)
  - `SCEN-TRUST-DECAY-01` (Repeated Violations & Adaptive Quarantine)
- `POST /api/simulations/scenarios/seed/` — Seed prebuilt scenarios
- `POST /api/simulations/scenarios/<uuid>/run/` — Execute scenario:
  ```json
  {
    "policy_id": null,
    "risk_budget": 25.0,
    "reset_agents_before_run": true
  }
  ```

### Workflow Runs (`/api/simulations/workflows/`)
- `GET /api/simulations/workflows/` — List workflow runs (`?status=`, `?taint_detected=true|false`)
- `GET /api/simulations/workflows/<uuid>/` — Detailed run with all `steps[]`
- `POST /api/simulations/workflows/run-custom/` — Execute custom multi-step workflow:
  ```json
  {
    "title": "Custom Taint Test",
    "risk_budget": 25.0,
    "reset_agents_before_run": true,
    "steps": [
      {
        "actor_agent": "ResearchAgent",
        "action_type": "PUBLIC_DOC_READ",
        "resource_id": "RES-DOC-EXT-01",
        "instruction": "Read external article"
      },
      {
        "actor_agent": "ResearchAgent",
        "target_agent": "EmailAgent",
        "action_type": "DATA_TRANSFER",
        "use_previous_artifact": true,
        "instruction": "Forward findings"
      }
    ]
  }
  ```
- `POST /api/simulations/workflows/<uuid>/step/` — Append and execute one interactive step on an existing workflow

---

## 6. Security Audit Log APIs (`/api/audit/`)

- `GET /api/audit/logs/` — Filterable audit stream (`?workflow_id=`, `?severity=INFO|LOW|MEDIUM|HIGH|CRITICAL`, `?event_type=`, `?decision=`, `?agent=`)
- `GET /api/audit/logs/verify-integrity/` — Verifies SHA-256 hash chain across all audit logs (`{"is_valid": true, "total_records": ...}`)

---

## 7. Research Experiments APIs (`/api/experiments/`)

- `GET /api/experiments/experiments/` — List comparative research experiments
- `POST /api/experiments/experiments/seed/` — Seed default Baseline RBAC vs AgentShadow X benchmark (`EXP-BENCHMARK-01`)
- `POST /api/experiments/experiments/<uuid>/run/` — Execute comparative benchmark returning `baseline_metrics`, `protected_metrics`, `comparative_summary`, and `per_scenario_results`
- `GET /api/experiments/runs/` — List historical experiment run results
