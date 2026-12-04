# AgentShadow X — Backend & Cybersecurity Engine

**AgentShadow X: A Provenance-Aware Adaptive Trust and Risk-Budgeted Authorization Framework for Secure Multi-Agent AI Systems**

## Architecture

The backend is built with Python, Django, Django REST Framework, and SQLite using modular Django applications:

- `agents`: Simulated AI agents (`CoordinatorAgent`, `ResearchAgent`, `EmailAgent`, `DatabaseAgent`, `FileAccessAgent`), synthetic resources, and bounded delegation tracking.
- `provenance`: Data lineage tracking and deterministic taint propagation across `TRUSTED`, `UNTRUSTED`, `SUSPICIOUS`, and `SENSITIVE` labels.
- `security_engine`:
  - **Adaptive Trust Engine**: Deterministic, explainable trust scoring with configurable weights, factor breakdowns, and automatic status adaptation (`ACTIVE` -> `RESTRICTED` -> `QUARANTINED`).
  - **Risk-Budget Engine**: Cumulative workflow risk calculation that preserves risk across delegations without resetting and enforces budget ceilings.
  - **Policy Decision Point (PDP)**: Central authorization evaluating identity, assigned permissions, resource sensitivity, provenance/taint, adaptive trust, delegation limits, and workflow risk budget (`ALLOW`, `DENY`, `RESTRICT`, `REQUIRE_APPROVAL`).
- `simulations`: Prebuilt and custom deterministic multi-agent workflows operating strictly on synthetic resources.
- `audit`: Tamper-evident SHA-256 hash-chained security audit logs.
- `experiments`: Reproducible comparative evaluation comparing Baseline Static RBAC vs AgentShadow X.
- `dashboard_api`: Aggregated analytics, provenance graphs, approval queues, and system bootstrap endpoints for the frontend.

## Running Locally

```bash
cd backend
pip install -r requirements.txt
python manage.py migrate
python manage.py seed_agentshadow
python manage.py test
python manage.py runserver
```

See [API_DOCUMENTATION.md](../documentation/API_DOCUMENTATION.md) for the complete REST API contract.
