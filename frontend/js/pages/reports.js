import { Api, unwrapList } from '../api.js';
import { initShell } from '../layout.js';
import {
  downloadTextFile,
  escapeHtml,
  formatDateTime,
  formatNumber,
  renderBadge,
  renderEmptyState,
  renderOfflineState,
} from '../ui.js';

let reportBundle = null;

async function loadReports() {
  const banner = document.getElementById('reports-status-banner');
  const container = document.getElementById('report-preview-container');
  const btnJson = document.getElementById('btn-export-json');
  const btnCsv = document.getElementById('btn-export-csv');
  banner.innerHTML = '';

  try {
    const [overview, riskAnalytics, workflowsRes, expRunsRes, integrity] = await Promise.all([
      Api.getOverview(),
      Api.getRiskAnalytics(),
      Api.listWorkflows(),
      Api.listExperimentRuns(),
      Api.verifyAuditIntegrity(),
    ]);

    const workflows = unwrapList(workflowsRes);
    const expRuns = unwrapList(expRunsRes);
    const latestExp = expRuns[0] || null;

    reportBundle = {
      generated_at: new Date().toISOString(),
      overview,
      risk_analytics: riskAnalytics,
      audit_integrity: integrity,
      latest_experiment_run: latestExp,
      workflows,
    };

    btnJson.disabled = false;
    btnCsv.disabled = workflows.length === 0;

    container.innerHTML = `
      <div class="card mb-4">
        <div class="card-header d-flex justify-content-between align-items-center">
          <span><i class="bi bi-file-earmark-bar-graph me-2 text-info"></i>AgentShadow X — Security &amp; Research Evaluation Report</span>
          <span class="small text-muted font-mono">Generated ${formatDateTime(reportBundle.generated_at)}</span>
        </div>
        <div class="card-body">
          <div class="row g-3 mb-4">
            <div class="col-md-3">
              <div class="kpi-card">
                <div class="kpi-label">Active Policy</div>
                <div class="kpi-value" style="font-size:1rem;">${escapeHtml(overview.active_policy?.name || '—')}</div>
              </div>
            </div>
            <div class="col-md-3">
              <div class="kpi-card">
                <div class="kpi-label">Agents / Avg Trust</div>
                <div class="kpi-value" style="font-size:1.15rem;">${overview.agents?.total ?? 0} / ${formatNumber(overview.agents?.average_trust_score, 2)}</div>
              </div>
            </div>
            <div class="col-md-3">
              <div class="kpi-card">
                <div class="kpi-label">Decisions (Allow / Deny)</div>
                <div class="kpi-value" style="font-size:1.15rem;">${overview.decisions?.ALLOW ?? 0} / ${overview.decisions?.DENY ?? 0}</div>
              </div>
            </div>
            <div class="col-md-3">
              <div class="kpi-card">
                <div class="kpi-label">Audit Chain Integrity</div>
                <div class="kpi-value" style="font-size:1rem;">${integrity.is_valid ? renderBadge('VALID', 'badge-allow') : renderBadge('INVALID', 'badge-critical')}</div>
              </div>
            </div>
          </div>

          <h6 class="text-info mb-2">Latest Comparative Experiment Benchmark</h6>
          ${
            latestExp
              ? `<div class="p-3 rounded border border-secondary-subtle mb-4 small">
                  <div><strong>Run:</strong> <span class="font-mono">${escapeHtml(latestExp.run_code)}</span> (${escapeHtml(latestExp.experiment_code)})</div>
                  <div class="mt-1">
                    Baseline Attack Block Rate: <span class="font-mono">${formatNumber((latestExp.baseline_metrics?.attack_block_rate || 0) * 100, 1)}%</span> ·
                    AgentShadow X Attack Block Rate: <span class="font-mono text-info fw-bold">${formatNumber((latestExp.protected_metrics?.attack_block_rate || 0) * 100, 1)}%</span>
                  </div>
                </div>`
              : '<div class="text-muted small mb-4">No benchmark experiment runs recorded yet.</div>'
          }

          <h6 class="text-info mb-2">Simulated Workflows Summary (${workflows.length})</h6>
          ${
            workflows.length === 0
              ? '<div class="text-muted small">No workflow simulations recorded yet.</div>'
              : `<div class="table-responsive">
                  <table class="table table-sm align-middle">
                    <thead>
                      <tr><th>Workflow ID</th><th>Title</th><th>Status</th><th>Tainted</th><th>Allowed</th><th>Denied</th><th>Cumulative Risk</th></tr>
                    </thead>
                    <tbody>
                      ${workflows
                        .map(
                          (w) => `
                          <tr>
                            <td class="font-mono small">${escapeHtml(w.workflow_id)}</td>
                            <td class="small">${escapeHtml(w.title)}</td>
                            <td>${renderBadge(w.status)}</td>
                            <td>${w.taint_detected ? 'Yes' : 'No'}</td>
                            <td class="font-mono small">${w.allowed_actions_count}</td>
                            <td class="font-mono small">${w.denied_actions_count}</td>
                            <td class="font-mono small">${formatNumber(w.cumulative_risk, 2)} / ${formatNumber(w.risk_budget, 2)}</td>
                          </tr>
                        `
                        )
                        .join('')}
                    </tbody>
                  </table>
                </div>`
          }
        </div>
      </div>
    `;
  } catch (err) {
    btnJson.disabled = true;
    btnCsv.disabled = true;
    renderOfflineState(banner, err);
    renderEmptyState(container, 'Report Data Unavailable', 'Connect to the backend server to compile real telemetry reports.');
  }
}

document.addEventListener('DOMContentLoaded', async () => {
  await initShell({
    activePage: 'reports',
    pageTitle: 'Reports',
    pageSubtitle: 'Export real backend security telemetry, simulation outcomes, and benchmark summaries',
    onRefresh: loadReports,
  });

  document.getElementById('btn-export-json').addEventListener('click', () => {
    if (!reportBundle) return;
    downloadTextFile(`agentshadow-x-report-${Date.now()}.json`, JSON.stringify(reportBundle, null, 2), 'application/json');
  });

  document.getElementById('btn-export-csv').addEventListener('click', () => {
    const workflows = reportBundle?.workflows || [];
    if (!workflows.length) return;
    const header = ['workflow_id', 'title', 'status', 'taint_detected', 'allowed', 'denied', 'restricted', 'cumulative_risk', 'risk_budget'];
    const rows = workflows.map((w) =>
      [
        w.workflow_id,
        `"${String(w.title || '').replace(/"/g, '""')}"`,
        w.status,
        w.taint_detected,
        w.allowed_actions_count,
        w.denied_actions_count,
        w.restricted_actions_count,
        w.cumulative_risk,
        w.risk_budget,
      ].join(',')
    );
    downloadTextFile(`agentshadow-x-workflows-${Date.now()}.csv`, [header.join(','), ...rows].join('\n'), 'text/csv');
  });

  document.getElementById('btn-print-report').addEventListener('click', () => window.print());

  await loadReports();
});
