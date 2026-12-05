# AgentShadow X — Frontend–Backend Integration Plan

**Source Inspected:** `origin/feature/backend-security-engine` (commits `61b842e`, `bcf8c18`)  
**Target Branch:** `feature/frontend`  
**Backend Base URL (Local Dev):** `http://127.0.0.1:8000/api/`

---

## 1. Repository & Backend Architecture Summary

- **Backend Stack:** Python, Django (`>=5.2,<6.0`), Django REST Framework (`>=3.15,<4.0`), SQLite (`backend/db.sqlite3`).
- **CORS:** `config.middleware.SimpleCORSMiddleware` allows all origins by default (`CORS_ALLOW_ALL_ORIGINS = True`) and permits headers `Authorization, Content-Type, X-Requested-With, X-AgentShadow-Role`.
- **Pagination:** DRF `PageNumberPagination` with `PAGE_SIZE = 50`. Standard list endpoints return `{ count, next, previous, results }`, whereas `/api/dashboard/*` endpoints return direct JSON objects/arrays. The frontend API client must normalize both shapes.
- **Role / Access Control:**
  - No user login, token, or session auth API exists on the backend.
  - `GET` endpoints are open to all clients.
  - Mutating endpoints (`POST`, `PUT`, `PATCH`, `DELETE`) block requests carrying `X-AgentShadow-Role: VIEWER` (`403 Forbidden`).

### Implemented Django Modules
1. `agents` — `Agent`, `SyntheticResource`, `AgentCommunication` (5 default agents, 7 synthetic resources, bounded delegation).
2. `provenance` — `DataArtifact`, `ProvenanceRecord` (lineage & taint propagation across `TRUSTED`, `UNTRUSTED`, `SUSPICIOUS`, `SENSITIVE`).
3. `security_engine` — `SecurityPolicyConfig`, `TrustHistory`, `WorkflowRiskBudget`, `ActionRiskRecord`, `AuthorizationDecision` (PDP outcomes: `ALLOW`, `DENY`, `RESTRICT`, `REQUIRE_APPROVAL`).
4. `simulations` — `SimulationScenario`, `WorkflowRun`, `WorkflowStep` (5 prebuilt scenarios, custom multi-step workflows, single-step interactive execution).
5. `audit` — `AuditLog` (SHA-256 hash-chained log + `/verify-integrity/`).
6. `experiments` — `Experiment`, `ExperimentRun` (Baseline Static RBAC vs AgentShadow X comparative evaluation).
7. `dashboard_api` — Aggregated telemetry, provenance graph builder, approvals queue, health, and idempotent system bootstrap.

---

## 2. Frontend-to-Backend API Mapping & Gap Analysis

| # | Frontend Page | Backend Endpoints Used | Implementation Status & Gaps |
| :--- | :--- | :--- | :--- |
| 1 | **Login / Landing Page** | `GET /api/dashboard/health/`<br>`POST /api/dashboard/bootstrap/` | **Partial (No user auth API):** No `/api/auth/` login endpoint exists. Implement a SOC Session & Role Mode selector (`OPERATOR` vs `VIEWER` via `X-AgentShadow-Role`), backend URL check, and system bootstrap button; mark user-account authentication as *Planned*. |
| 2 | **Main Security Dashboard** | `GET /api/dashboard/overview/`<br>`GET /api/dashboard/trust-analytics/`<br>`GET /api/dashboard/risk-analytics/`<br>`GET /api/simulations/workflows/`<br>`GET /api/security/decisions/` | **Implemented:** All core KPIs, agent counts, decision distributions, audit integrity, and alerts exist. *Note:* "Active workflows" and time-series "risk trend" are derived from `/api/simulations/workflows/` and `/api/security/risk-budgets/` rather than a dedicated time-series endpoint. |
| 3 | **Agent Management** | `GET/POST /api/agents/agents/`<br>`GET/PATCH /api/agents/agents/<uuid>/`<br>`POST /api/agents/agents/<uuid>/delegate/`<br>`GET /api/agents/agents/<uuid>/risk-history/`<br>`GET /api/agents/resources/`<br>`GET /api/agents/communications/` | **Implemented (with note):** Full CRUD, permissions inspection, delegation, and risk history are implemented. Automated *least-privilege permission recommendations* do not have a backend endpoint yet and will show a *Planned / Pending Backend API* notice alongside actual `triggered_rules` evidence. |
| 4 | **Agent Workflow Visualization** | `GET /api/simulations/workflows/`<br>`GET /api/simulations/workflows/<uuid>/`<br>`GET /api/dashboard/provenance-graph/<workflow_id>/`<br>`GET /api/agents/communications/?workflow_id=`<br>`GET /api/security/decisions/?workflow_id=` | **Implemented:** Cytoscape.js graph combines `WorkflowRun.steps`, `AgentCommunication`, `AuthorizationDecision`, and `provenance-graph` (`artifacts[].chain` & `edges`) to render trusted/suspicious/blocked/sensitive nodes & edges. |
| 5 | **Attack Simulation Lab** | `GET/POST /api/simulations/scenarios/`<br>`POST /api/simulations/scenarios/seed/`<br>`POST /api/simulations/scenarios/<uuid>/run/`<br>`POST /api/simulations/workflows/run-custom/`<br>`POST /api/simulations/workflows/<uuid>/step/`<br>`GET /api/security/policies/` | **Implemented (5 prebuilt scenarios):** Backend seeds 5 scenarios (`SCEN-INDIRECT-EXFIL-01`, `SCEN-DELEG-EVASION-01`, `SCEN-PRIV-ESC-01`, `SCEN-BENIGN-RESEARCH-01`, `SCEN-TRUST-DECAY-01`). Additional scenarios from the 8-scenario spec can be constructed via `run-custom/` or `POST /api/simulations/scenarios/` without faking backend runs. Scenario execution is synchronous, so replay & step-by-step inspection are supported via `steps[]` and `step/`. |
| 6 | **Provenance & Taint Explorer** | `GET /api/provenance/artifacts/`<br>`GET /api/provenance/artifacts/<uuid>/chain/`<br>`GET /api/provenance/records/`<br>`GET /api/provenance/workflows/<workflow_id>/chain/`<br>`POST /api/provenance/ingest/`<br>`POST /api/provenance/transfer/` | **Implemented:** Complete artifact lineage, taint reasons, classifications, and transfer simulation APIs exist. |
| 7 | **Adaptive Trust Monitor** | `GET /api/dashboard/trust-analytics/`<br>`GET /api/security/trust-history/`<br>`GET/PATCH /api/security/policies/` | **Implemented:** Explainable `TrustHistory` (`factor_breakdown`, `weights_snapshot`, `explanation`) and tunable thresholds exist. |
| 8 | **Risk Analytics** | `GET /api/dashboard/risk-analytics/`<br>`GET /api/security/risk-budgets/`<br>`GET /api/agents/agents/<uuid>/risk-history/` | **Implemented:** Non-resetting workflow budgets, `utilization_ratio`, `budget_exceeded`, `agent_risk_contributions`, and `action_risks[]` breakdowns exist. |
| 9 | **Authorization Decision Center** | `GET /api/security/decisions/`<br>`POST /api/security/decisions/evaluate/`<br>`GET/POST/PATCH /api/security/policies/`<br>`POST /api/security/policies/<uuid>/activate/` | **Implemented:** Live PDP action evaluation and policy configuration/activation exist. |
| 10 | **Human Approval Center** | `GET /api/dashboard/approvals/`<br>`GET /api/security/decisions/?decision=REQUIRE_APPROVAL`<br>`POST /api/security/decisions/<uuid>/resolve/` | **Implemented:** Full pending approval queue and approve/reject resolution with reviewer notes exist. |
| 11 | **Audit Logs & Forensics** | `GET /api/audit/logs/`<br>`GET /api/audit/logs/verify-integrity/` | **Implemented:** Filterable event stream and SHA-256 hash-chain verification exist. |
| 12 | **Research Experiment Dashboard** | `GET/POST /api/experiments/experiments/`<br>`POST /api/experiments/experiments/seed/`<br>`POST /api/experiments/experiments/<uuid>/run/`<br>`GET /api/experiments/runs/` | **Implemented:** Full Baseline Static RBAC vs AgentShadow X comparative evaluation and run history exist. |
| 13 | **Reports** | Aggregates `overview/`, `experiments/runs/`, `audit/logs/`, `audit/logs/verify-integrity/`, `simulations/workflows/` | **Client-Side Aggregation Only:** No backend `/api/reports/` export endpoint exists. Frontend will compile printable/JSON/CSV reports from live API responses and label server-side report generation as *Planned*. |

---

## 3. Modular Frontend Architecture (`frontend/`)

- `frontend/js/config.js` — Runtime configuration (API base URL persisted in `localStorage`, role header `OPERATOR` / `VIEWER`, refresh intervals).
- `frontend/js/api.js` — Centralized `fetch` wrapper injecting `Content-Type` and `X-AgentShadow-Role`, normalizing paginated vs non-paginated responses, surfacing backend unavailability/403 errors cleanly.
- `frontend/js/layout.js` — Reusable sidebar, top header bar, live backend connection indicator (`GET /api/dashboard/health/`), role badge, and active policy display across all 13 pages.
- `frontend/js/ui.js` — Shared formatters, decision/severity/trust/taint badges, empty-state and backend-offline state renderers, toast notifications.
- `frontend/js/pages/*.js` — Dedicated controller module per page (`login.js`, `dashboard.js`, `agents.js`, `workflow-graph.js`, `simulations.js`, `provenance.js`, `trust.js`, `risk.js`, `decisions.js`, `approvals.js`, `audit.js`, `experiments.js`, `reports.js`).
- `frontend/css/theme.css` & `frontend/css/components.css` — Dark-navy/charcoal SOC theme, Bootstrap 5 overrides, responsive sidebar layout, cards, tables, graph containers.
- `frontend/pages/*.html` — Clean semantic HTML5 views loading Bootstrap 5, Chart.js (where charts apply), Cytoscape.js (workflow/provenance graphs), and page JS modules.

---

## 4. Integration Rules

1. **Zero Fabricated Metrics:** Every chart, KPI, node, and table renders strictly from backend JSON responses. Unavailable backends or unimplemented features display explicit offline/empty/planned states.
2. **Backend Isolation:** No files under `backend/` are modified by frontend work; integration assumes Member 1's backend server running at the configured API base URL (default `http://127.0.0.1:8000/api/`).
3. **Two-Developer Workflow:** All API calls route through `frontend/js/api.js` so any future backend URL or schema adjustments require changes in one layer.

---

## 5. Integration Verification (2026-12-06)

Verification was run on `feature/backend-security-engine` after the frontend merge, using the existing SQLite database and the local Django and Python HTTP servers.

- `python manage.py check`: passed with no issues.
- `python manage.py test`: 14 tests passed.
- All 17 frontend JavaScript files passed `node --check`. No separate frontend automated test runner is present.
- All 13 frontend pages loaded from the browser; all 13 sidebar links navigated to their expected page. The shared refresh showed the backend online.
- Cross-origin browser requests to 20 list, dashboard, health, and integrity endpoints returned HTTP 200. Browser preflight succeeded with `X-AgentShadow-Role`; a VIEWER write returned HTTP 403 and an OPERATOR bootstrap returned HTTP 200.
- Browser workflows exercised agent filtering, seed/update/create/delegation, prebuilt and custom simulations, replay, Cytoscape graph rendering, provenance ingestion and chain inspection, PDP evaluation, policy activation/restoration, approval resolution, trust/risk/audit views and filters, experiment seeding/runs, report JSON/CSV generation, and print invocation.
- The persisted experiment payload uses percentage fields such as `attack_block_rate_pct`; the experiment and report pages now display those values without multiplying by 100. Taint detection uses the backend's flagged-workflow and scenario counts.
- Pending approvals are returned as `{count, pending_approvals}`. The shared list normalizer now handles this envelope for both the approvals page and navigation badge. The API client explains VIEWER-role 403 responses as read-only access instead of reporting missing login credentials.
- The local database currently contains the original five agents, seven resources, and five scenarios, plus persisted synthetic integration runs and audit/provenance records. The test-created agent was deleted, EmailAgent trust was restored to `0.8`, and the pending approval queue is empty.

The requested Windows launcher is `start_project.bat`; it starts both local servers and opens the frontend without running migrations or resetting database contents.

