/**
 * AgentShadow X — Centralized Fetch API Client
 * Integrates strictly with Member 1's Django REST Framework backend.
 */
import { AppConfig } from './config.js';

export class ApiError extends Error {
  constructor(message, { status = 0, isNetworkError = false, payload = null } = {}) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.isNetworkError = isNetworkError;
    this.payload = payload;
  }
}

export function unwrapList(data) {
  if (Array.isArray(data)) return data;
  if (data && Array.isArray(data.results)) return data.results;
  if (data && Array.isArray(data.pending_approvals)) return data.pending_approvals;
  return [];
}

export function toQueryString(params = {}) {
  const sp = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => {
    if (v !== undefined && v !== null && v !== '') {
      sp.append(k, String(v));
    }
  });
  const qs = sp.toString();
  return qs ? `?${qs}` : '';
}

async function request(path, options = {}) {
  const base = AppConfig.getApiBase();
  const normalizedPath = path.startsWith('/') ? path : `/${path}`;
  const url = `${base}${normalizedPath}`;

  const headers = {
    Accept: 'application/json',
    'X-AgentShadow-Role': AppConfig.getRole(),
    ...(options.headers || {}),
  };

  if (options.body && !(options.body instanceof FormData)) {
    headers['Content-Type'] = 'application/json';
  }

  let response;
  try {
    response = await fetch(url, {
      ...options,
      headers,
      body: options.body && typeof options.body !== 'string' ? JSON.stringify(options.body) : options.body,
    });
  } catch (err) {
    throw new ApiError(
      `Unable to reach backend at ${base}. Verify Django server is running and CORS is enabled.`,
      { status: 0, isNetworkError: true }
    );
  }

  const contentType = response.headers.get('content-type') || '';
  const payload = contentType.includes('application/json')
    ? await response.json().catch(() => null)
    : await response.text().catch(() => null);

  if (!response.ok) {
    const detail =
      response.status === 403 && AppConfig.getRole() === 'VIEWER'
        ? 'The VIEWER role is read-only. Switch to OPERATOR to perform this action.'
        : (payload && (payload.detail || payload.message || payload.error)) ||
          (typeof payload === 'object' && payload ? JSON.stringify(payload) : null) ||
          `HTTP ${response.status} ${response.statusText}`;
    throw new ApiError(detail, { status: response.status, payload });
  }

  return payload;
}

export const Api = {
  request,

  // Dashboard & Telemetry
  getHealth: () => request('/dashboard/health/'),
  bootstrapSystem: () => request('/dashboard/bootstrap/', { method: 'POST', body: {} }),
  getOverview: () => request('/dashboard/overview/'),
  getTrustAnalytics: () => request('/dashboard/trust-analytics/'),
  getRiskAnalytics: () => request('/dashboard/risk-analytics/'),
  getPendingApprovals: () => request('/dashboard/approvals/'),
  getProvenanceGraph: (workflowId) => request(`/dashboard/provenance-graph/${encodeURIComponent(workflowId)}/`),

  // Agents, Resources & Communications
  listAgents: (params) => request(`/agents/agents/${toQueryString(params)}`),
  getAgent: (id) => request(`/agents/agents/${id}/`),
  createAgent: (body) => request('/agents/agents/', { method: 'POST', body }),
  updateAgent: (id, body) => request(`/agents/agents/${id}/`, { method: 'PATCH', body }),
  seedAgents: (reset = false) => request('/agents/agents/seed/', { method: 'POST', body: { reset } }),
  delegateAgent: (id, body) => request(`/agents/agents/${id}/delegate/`, { method: 'POST', body }),
  getAgentRiskHistory: (id) => request(`/agents/agents/${id}/risk-history/`),

  listResources: (params) => request(`/agents/resources/${toQueryString(params)}`),
  createResource: (body) => request('/agents/resources/', { method: 'POST', body }),
  listCommunications: (params) => request(`/agents/communications/${toQueryString(params)}`),

  // Provenance & Taint
  listArtifacts: (params) => request(`/provenance/artifacts/${toQueryString(params)}`),
  getArtifactChain: (id) => request(`/provenance/artifacts/${id}/chain/`),
  listProvenanceRecords: (params) => request(`/provenance/records/${toQueryString(params)}`),
  getWorkflowProvenanceChain: (wfId) => request(`/provenance/workflows/${encodeURIComponent(wfId)}/chain/`),
  ingestProvenance: (body) => request('/provenance/ingest/', { method: 'POST', body }),
  transferProvenance: (body) => request('/provenance/transfer/', { method: 'POST', body }),

  // Security Engine & PDP
  listPolicies: () => request('/security/policies/'),
  createPolicy: (body) => request('/security/policies/', { method: 'POST', body }),
  updatePolicy: (id, body) => request(`/security/policies/${id}/`, { method: 'PATCH', body }),
  activatePolicy: (id) => request(`/security/policies/${id}/activate/`, { method: 'POST', body: {} }),
  listTrustHistory: (params) => request(`/security/trust-history/${toQueryString(params)}`),
  listRiskBudgets: (params) => request(`/security/risk-budgets/${toQueryString(params)}`),
  listDecisions: (params) => request(`/security/decisions/${toQueryString(params)}`),
  evaluateAction: (body) => request('/security/decisions/evaluate/', { method: 'POST', body }),
  resolveDecision: (id, body) => request(`/security/decisions/${id}/resolve/`, { method: 'POST', body }),

  // Simulations & Workflows
  listScenarios: () => request('/simulations/scenarios/'),
  createScenario: (body) => request('/simulations/scenarios/', { method: 'POST', body }),
  seedScenarios: (reset = false) => request('/simulations/scenarios/seed/', { method: 'POST', body: { reset } }),
  runScenario: (id, body) => request(`/simulations/scenarios/${id}/run/`, { method: 'POST', body }),
  listWorkflows: (params) => request(`/simulations/workflows/${toQueryString(params)}`),
  getWorkflow: (id) => request(`/simulations/workflows/${id}/`),
  runCustomWorkflow: (body) => request('/simulations/workflows/run-custom/', { method: 'POST', body }),
  stepWorkflow: (id, body) => request(`/simulations/workflows/${id}/step/`, { method: 'POST', body }),

  // Audit Logs
  listAuditLogs: (params) => request(`/audit/logs/${toQueryString(params)}`),
  verifyAuditIntegrity: () => request('/audit/logs/verify-integrity/'),

  // Experiments
  listExperiments: () => request('/experiments/experiments/'),
  createExperiment: (body) => request('/experiments/experiments/', { method: 'POST', body }),
  seedExperiments: () => request('/experiments/experiments/seed/', { method: 'POST', body: {} }),
  runExperiment: (id) => request(`/experiments/experiments/${id}/run/`, { method: 'POST', body: {} }),
  listExperimentRuns: () => request('/experiments/runs/'),
};

