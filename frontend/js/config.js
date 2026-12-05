/**
 * AgentShadow X — Runtime Configuration & Navigation Registry
 */
export const DEFAULT_API_BASE = 'http://127.0.0.1:8000/api';

const STORAGE_KEYS = {
  apiBase: 'agentshadow_api_base',
  role: 'agentshadow_role',
  operatorName: 'agentshadow_operator_name',
};

export const AppConfig = {
  getApiBase() {
    const saved = localStorage.getItem(STORAGE_KEYS.apiBase);
    return (saved || DEFAULT_API_BASE).replace(/\/+$/, '');
  },
  setApiBase(url) {
    const cleaned = String(url || DEFAULT_API_BASE).trim().replace(/\/+$/, '');
    localStorage.setItem(STORAGE_KEYS.apiBase, cleaned || DEFAULT_API_BASE);
  },
  getRole() {
    const role = localStorage.getItem(STORAGE_KEYS.role);
    return role === 'VIEWER' ? 'VIEWER' : 'OPERATOR';
  },
  setRole(role) {
    localStorage.setItem(STORAGE_KEYS.role, role === 'VIEWER' ? 'VIEWER' : 'OPERATOR');
  },
  getOperatorName() {
    return localStorage.getItem(STORAGE_KEYS.operatorName) || 'Research Operator';
  },
  setOperatorName(name) {
    localStorage.setItem(STORAGE_KEYS.operatorName, String(name || 'Research Operator').trim());
  },
};

export const NAV_SECTIONS = [
  {
    label: 'Command & Access',
    items: [
      { id: 'dashboard', title: 'Security Dashboard', href: 'dashboard.html', icon: 'bi-speedometer2' },
      { id: 'login', title: 'Session & Landing', href: 'login.html', icon: 'bi-shield-lock' },
    ],
  },
  {
    label: 'Agents & Lineage',
    items: [
      { id: 'agents', title: 'Agent Management', href: 'agents.html', icon: 'bi-cpu' },
      { id: 'workflow-graph', title: 'Workflow Visualization', href: 'workflow-graph.html', icon: 'bi-diagram-3' },
      { id: 'provenance', title: 'Provenance & Taint', href: 'provenance.html', icon: 'bi-bezier2' },
    ],
  },
  {
    label: 'Defense & Evaluation',
    items: [
      { id: 'simulations', title: 'Attack Simulation Lab', href: 'simulations.html', icon: 'bi-bug' },
      { id: 'trust-monitor', title: 'Adaptive Trust Monitor', href: 'trust-monitor.html', icon: 'bi-activity' },
      { id: 'risk-analytics', title: 'Risk Analytics', href: 'risk-analytics.html', icon: 'bi-graph-up-arrow' },
      { id: 'decisions', title: 'Authorization Center', href: 'decisions.html', icon: 'bi-shield-check' },
      { id: 'approvals', title: 'Human Approvals', href: 'approvals.html', icon: 'bi-person-check', badgeId: 'nav-pending-approvals' },
    ],
  },
  {
    label: 'Forensics & Research',
    items: [
      { id: 'audit-logs', title: 'Audit Logs & Forensics', href: 'audit-logs.html', icon: 'bi-journal-text' },
      { id: 'experiments', title: 'Research Experiments', href: 'experiments.html', icon: 'bi-flask' },
      { id: 'reports', title: 'Reports', href: 'reports.html', icon: 'bi-file-earmark-bar-graph' },
    ],
  },
];

