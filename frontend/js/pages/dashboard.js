import { Api, unwrapList } from '../api.js';
import { initShell } from '../layout.js';
import {
  destroyChart,
  escapeHtml,
  formatDateTime,
  formatNumber,
  renderBadge,
  renderChart,
  renderEmptyState,
  renderOfflineState,
} from '../ui.js';

function resetChartsToEmpty(reasonTitle, reasonSubtitle) {
  ['chart-risk-trend', 'chart-trust-compare', 'chart-decisions', 'chart-security-events'].forEach((id) => {
    destroyChart(id);
    const canvas = document.getElementById(id);
    if (canvas) canvas.classList.add('d-none');
  });
  [
    'chart-risk-trend-empty',
    'chart-trust-empty',
    'chart-decisions-empty',
    'chart-events-empty',
  ].forEach((emptyId) => {
    const el = document.getElementById(emptyId);
    if (el) {
      el.classList.remove('d-none');
      renderEmptyState(el, reasonTitle, reasonSubtitle);
    }
  });
}

function toggleChartState(canvasId, emptyId, hasData, emptyTitle, emptySubtitle) {
  const canvas = document.getElementById(canvasId);
  const empty = document.getElementById(emptyId);
  if (!hasData) {
    destroyChart(canvasId);
    canvas?.classList.add('d-none');
    empty?.classList.remove('d-none');
    renderEmptyState(empty, emptyTitle, emptySubtitle);
    return false;
  }
  canvas?.classList.remove('d-none');
  empty?.classList.add('d-none');
  return true;
}

async function loadDashboard() {
  const banner = document.getElementById('dashboard-banner');
  banner.innerHTML = '';

  try {
    const [overview, trustAnalytics, riskAnalytics, workflowsRes, decisionsRes, auditLogsRes] = await Promise.all([
      Api.getOverview(),
      Api.getTrustAnalytics(),
      Api.getRiskAnalytics(),
      Api.listWorkflows(),
      Api.listDecisions(),
      Api.listAuditLogs(),
    ]);

    const workflows = unwrapList(workflowsRes);
    const decisions = unwrapList(decisionsRes);
    const auditLogs = unwrapList(auditLogsRes);

    // KPI Cards
    const agentsMeta = overview.agents || {};
    const statusCounts = agentsMeta.by_status || {};
    const activeWorkflows = workflows.filter((w) => w.status === 'RUNNING' || w.status === 'PAUSED_FOR_APPROVAL').length;
    const dec = overview.decisions || {};

    document.getElementById('kpi-total-agents').textContent = agentsMeta.total ?? 0;
    document.getElementById('kpi-agents-sub').textContent =
      `Restricted: ${statusCounts.RESTRICTED ?? 0} | Quarantined: ${statusCounts.QUARANTINED ?? 0}`;

    document.getElementById('kpi-active-agents').textContent = statusCounts.ACTIVE ?? 0;
    document.getElementById('kpi-avg-trust').textContent = `Avg trust: ${formatNumber(agentsMeta.average_trust_score, 2)}`;

    document.getElementById('kpi-active-workflows').textContent = activeWorkflows;
    document.getElementById('kpi-workflows-sub').textContent =
      `Total runs: ${overview.workflows?.total ?? workflows.length} (${overview.workflows?.taint_detected_count ?? 0} tainted)`;

    document.getElementById('kpi-blocked-actions').textContent = dec.DENY ?? 0;
    document.getElementById('kpi-restricted-sub').textContent = `Restricted: ${dec.RESTRICT ?? 0}`;

    document.getElementById('kpi-pending-approvals').textContent = dec.pending_approvals ?? 0;

    // Aggregate risk budget consumption from tracked workflows
    const budgets = riskAnalytics.workflow_budgets || [];
    const totalCumRisk = budgets.reduce((sum, b) => sum + Number(b.cumulative_risk || 0), 0);
    const totalBudgetCap = budgets.reduce((sum, b) => sum + Number(b.risk_budget || 0), 0);
    const ratio = totalBudgetCap > 0 ? totalCumRisk / totalBudgetCap : 0;
    const pct = Math.min(100, Math.round(ratio * 100));

    let riskStatusBadge = renderBadge('NO DATA', 'badge-neutral');
    if (budgets.length > 0) {
      if (riskAnalytics.exceeded_budgets_count > 0 || ratio >= 0.85) {
        riskStatusBadge = renderBadge('ELEVATED / EXCEEDED', 'badge-critical');
      } else if (ratio >= 0.5) {
        riskStatusBadge = renderBadge('MODERATE', 'badge-medium');
      } else {
        riskStatusBadge = renderBadge('CONTROLLED', 'badge-low');
      }
    }
    document.getElementById('kpi-risk-status').innerHTML = riskStatusBadge;
    document.getElementById('kpi-budget-sub').textContent =
      budgets.length > 0 ? `${pct}% across ${budgets.length} workflow(s)` : 'No tracked budgets';

    document.getElementById('budget-summary-label').textContent =
      budgets.length > 0
        ? `${formatNumber(totalCumRisk, 2)} / ${formatNumber(totalBudgetCap, 2)} risk units (${riskAnalytics.exceeded_budgets_count || 0} exceeded)`
        : 'No workflow budgets recorded yet';

    const bar = document.getElementById('budget-progress-bar');
    bar.style.width = `${pct}%`;
    bar.className = `soc-progress-bar ${
      ratio >= 0.85 ? 'bg-danger' : ratio >= 0.6 ? 'bg-warning' : 'bg-info'
    }`;

    const integrity = overview.audit_integrity || {};
    document.getElementById('audit-integrity-badge').innerHTML = integrity.is_valid
      ? `<span class="soc-badge badge-allow"><i class="bi bi-lock-fill"></i> Audit Hash Chain Valid (${integrity.total_records ?? 0})</span>`
      : `<span class="soc-badge badge-critical"><i class="bi bi-exclamation-triangle-fill"></i> Integrity Issue</span>`;

    // Chart 1: Risk Trend across chronological workflow budgets
    const chronoBudgets = [...budgets].reverse();
    if (toggleChartState('chart-risk-trend', 'chart-risk-trend-empty', chronoBudgets.length > 0, 'No Workflow Budgets', 'Run a simulation to track workflow risk vs budget ceiling.')) {
      renderChart('chart-risk-trend', {
        type: 'line',
        data: {
          labels: chronoBudgets.map((b) => b.workflow_id),
          datasets: [
            {
              label: 'Cumulative Risk',
              data: chronoBudgets.map((b) => b.cumulative_risk),
              borderColor: '#22d3ee',
              backgroundColor: 'rgba(34, 211, 238, 0.14)',
              fill: true,
              tension: 0.25,
            },
            {
              label: 'Budget Ceiling',
              data: chronoBudgets.map((b) => b.risk_budget),
              borderColor: '#ef4444',
              borderDash: [5, 5],
              fill: false,
              tension: 0.1,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          scales: { y: { beginAtZero: true } },
        },
      });
    }

    // Chart 2: Agent Trust Comparison
    const agents = trustAnalytics.agents || [];
    if (toggleChartState('chart-trust-compare', 'chart-trust-empty', agents.length > 0, 'No Agents Seeded', 'Bootstrap the backend from Session & Landing to load agents.')) {
      renderChart('chart-trust-compare', {
        type: 'bar',
        data: {
          labels: agents.map((a) => a.name),
          datasets: [
            {
              label: 'Trust Score',
              data: agents.map((a) => a.trust_score),
              backgroundColor: agents.map((a) =>
                a.trust_score >= 0.7 ? '#10b981' : a.trust_score >= 0.4 ? '#f59e0b' : '#ef4444'
              ),
              borderRadius: 6,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          scales: { y: { min: 0, max: 1 } },
          plugins: { legend: { display: false } },
        },
      });
    }

    // Chart 3: Allowed vs Denied Actions
    const totalDec = dec.total ?? 0;
    if (toggleChartState('chart-decisions', 'chart-decisions-empty', totalDec > 0, 'No Authorization Decisions', 'Evaluate actions or execute a workflow to record decisions.')) {
      renderChart('chart-decisions', {
        type: 'doughnut',
        data: {
          labels: ['ALLOW', 'DENY', 'RESTRICT', 'REQUIRE_APPROVAL'],
          datasets: [
            {
              data: [dec.ALLOW ?? 0, dec.DENY ?? 0, dec.RESTRICT ?? 0, dec.REQUIRE_APPROVAL ?? 0],
              backgroundColor: ['#10b981', '#ef4444', '#f59e0b', '#38bdf8'],
              borderWidth: 0,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          cutout: '62%',
        },
      });
    }

    // Chart 4: Security Event Distribution
    const eventCounts = {};
    auditLogs.forEach((entry) => {
      const key = entry.event_type || 'UNKNOWN';
      eventCounts[key] = (eventCounts[key] || 0) + 1;
    });
    const eventEntries = Object.entries(eventCounts);
    if (toggleChartState('chart-security-events', 'chart-events-empty', eventEntries.length > 0, 'No Security Events', 'Audit log events will populate after activity occurs.')) {
      renderChart('chart-security-events', {
        type: 'bar',
        data: {
          labels: eventEntries.map(([k]) => k),
          datasets: [
            {
              label: 'Events',
              data: eventEntries.map(([, v]) => v),
              backgroundColor: '#3b82f6',
              borderRadius: 5,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          indexAxis: 'y',
          plugins: { legend: { display: false } },
        },
      });
    }

    // Recent Alerts Table
    const alerts = overview.recent_security_alerts || [];
    const alertsContainer = document.getElementById('recent-alerts-container');
    if (alerts.length === 0) {
      renderEmptyState(alertsContainer, 'No High/Critical Alerts', 'No high or critical severity events recorded yet.');
    } else {
      alertsContainer.innerHTML = `
        <div class="table-responsive">
          <table class="table table-hover align-middle">
            <thead>
              <tr>
                <th>Severity</th>
                <th>Event</th>
                <th>Agent</th>
                <th>Summary</th>
                <th>Time</th>
              </tr>
            </thead>
            <tbody>
              ${alerts
                .map(
                  (a) => `
                  <tr>
                    <td>${renderBadge(a.severity)}</td>
                    <td class="font-mono small">${escapeHtml(a.event_type)}</td>
                    <td>${escapeHtml(a.agent_name || '—')}</td>
                    <td class="small">${escapeHtml(a.summary)}</td>
                    <td class="small text-muted text-nowrap">${formatDateTime(a.created_at)}</td>
                  </tr>
                `
                )
                .join('')}
            </tbody>
          </table>
        </div>
      `;
    }

    // Recent Decisions Table
    const decisionsContainer = document.getElementById('recent-decisions-container');
    const latestDecisions = decisions.slice(0, 8);
    if (latestDecisions.length === 0) {
      renderEmptyState(decisionsContainer, 'No Authorization Decisions', 'Run a scenario or evaluate an action to see PDP results.');
    } else {
      decisionsContainer.innerHTML = `
        <div class="table-responsive">
          <table class="table table-hover align-middle">
            <thead>
              <tr>
                <th>Decision</th>
                <th>Agent</th>
                <th>Action</th>
                <th>Risk</th>
                <th>Workflow</th>
              </tr>
            </thead>
            <tbody>
              ${latestDecisions
                .map(
                  (d) => `
                  <tr>
                    <td>${renderBadge(d.decision)}</td>
                    <td>${escapeHtml(d.agent_name)}</td>
                    <td class="font-mono small">${escapeHtml(d.action_type)}</td>
                    <td class="font-mono small">+${formatNumber(d.action_risk, 2)}</td>
                    <td class="font-mono small text-info">${escapeHtml(d.workflow_id || '—')}</td>
                  </tr>
                `
                )
                .join('')}
            </tbody>
          </table>
        </div>
      `;
    }
  } catch (err) {
    renderOfflineState(banner, err, { retryFnName: 'dashboard' });
    banner.querySelector('[data-retry-trigger]')?.addEventListener('click', loadDashboard);
    resetChartsToEmpty('Unavailable Offline', 'Connect to the backend server to render live telemetry charts.');
    renderEmptyState('#recent-alerts-container', 'Alerts Unavailable', 'Waiting for backend connection.');
    renderEmptyState('#recent-decisions-container', 'Decisions Unavailable', 'Waiting for backend connection.');
  }
}

document.addEventListener('DOMContentLoaded', async () => {
  await initShell({
    activePage: 'dashboard',
    pageTitle: 'Main Security Dashboard',
    pageSubtitle: 'Real-time multi-agent posture, trust telemetry, risk-budget consumption, and alerts',
    onRefresh: loadDashboard,
  });
  await loadDashboard();
});
