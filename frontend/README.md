# AgentShadow X Frontend

Frontend user interface for **AgentShadow X: A Provenance-Aware Adaptive Trust and Risk-Budgeted Authorization Framework for Secure Multi-Agent AI Systems**.

## Directory Structure

- **`index.html`** — Entry redirect to `pages/login.html`.
- **`components/`** — Reusable UI shell reference (`shell-template.html`).
- **`pages/`** — All 13 responsive SOC HTML5 views:
  1. `login.html` — Session role selector (`OPERATOR` / `VIEWER`), backend health check & bootstrap
  2. `dashboard.html` — Main Security Dashboard (KPIs, 4 Chart.js visualizations, alerts, decisions)
  3. `agents.html` — Agent Management (profiles, permissions, delegation, risk history)
  4. `workflow-graph.html` — Interactive Cytoscape.js Multi-Agent & Data Flow Graph
  5. `simulations.html` — Attack Simulation Lab (prebuilt + 8 custom scenario templates + replay)
  6. `provenance.html` — Provenance & Taint Explorer (artifact lineage, ingestion, transfer records)
  7. `trust-monitor.html` — Adaptive Trust Monitor (leaderboard, Chart.js chart, explainable factor history)
  8. `risk-analytics.html` — Risk Analytics (non-resetting workflow budgets, action breakdowns)
  9. `decisions.html` — Authorization Decision Center (live PDP evaluation, policy switcher)
  10. `approvals.html` — Human Approval Center (pending queue & approve/reject resolution)
  11. `audit-logs.html` — Audit Logs & Forensics (SHA-256 hash-chain verification & payload inspection)
  12. `experiments.html` — Research Experiment Dashboard (Baseline Static RBAC vs AgentShadow X)
  13. `reports.html` — Reports (live telemetry compilation, JSON/CSV/Print-PDF export)
- **`css/`** — SOC dark-navy theme (`theme.css`) and reusable components (`components.css`).
- **`js/`** — Modular ES modules (`config.js`, `api.js`, `ui.js`, `layout.js`) and per-page controllers in `js/pages/`.
- **`assets/`** — Static SVG brand mark (`logo.svg`).

## Running Locally

### Windows Full-Stack Start

From the repository root, run `start_project.bat`. It starts Django at `http://127.0.0.1:8000`, serves the frontend at `http://127.0.0.1:5173`, and opens the application. Python, Django, and Django REST Framework must be installed; the script does not migrate or seed the existing database.

### Manual Start

Start the backend from `backend/`:

```bash
python manage.py runserver 127.0.0.1:8000
```

In a second terminal, serve `frontend/` over HTTP (required for ES modules):

```bash
cd frontend
python -m http.server 5173 --bind 127.0.0.1
```

Open `http://127.0.0.1:5173/`; the entry page redirects to Session & Landing. The default API base is `http://127.0.0.1:8000/api`.

> **Note:** Frontend views use the Django REST APIs and display offline/empty states whenever the backend is unreachable. User-account authentication is not implemented; VIEWER/OPERATOR is a client role header, not an authentication boundary.
