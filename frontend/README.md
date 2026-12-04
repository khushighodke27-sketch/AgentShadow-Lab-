# AgentShadow X Frontend

Frontend user interface for **AgentShadow X: A Provenance-Aware Adaptive Trust and Risk-Budgeted Authorization Framework for Secure Multi-Agent AI Systems**.

## Directory Structure

- **`components/`** — Reusable UI building blocks shared across pages (e.g., navigation sidebar, top bar, status badges, modal templates, alert banners).
- **`pages/`** — Individual HTML page views for the 13 platform sections (Login/Landing, Main Security Dashboard, Agent Management, Workflow Visualization, Attack Simulation Lab, Provenance & Taint Explorer, Adaptive Trust Monitor, Risk Analytics, Authorization Decision Center, Human Approval Center, Audit Logs & Forensics, Research Experiment Dashboard, and Reports).
- **`css/`** — Modular stylesheets defining the SOC/cybersecurity dark-navy theme, layout grid, typography, risk/trust indicators, and responsive breakpoints.
- **`js/`** — Modular JavaScript files for backend API integration (`fetch`), authentication/session state, Chart.js visualizations, Cytoscape.js workflow graphs, and per-page controllers.
- **`assets/`** — Static media assets such as logos, icons, SVG badges, and diagrams.

> **Note:** Backend modules live outside `frontend/` and are managed separately. Frontend views integrate exclusively with the backend REST APIs without hardcoded fake security metrics.

