import { Api, unwrapList } from '../api.js';
import { initShell } from '../layout.js';
import {
  destroyChart,
  escapeHtml,
  formatNumber,
  renderBadge,
  renderChart,
  renderEmptyState,
  renderOfflineState,
} from '../ui.js';

function renderBudgetBreakdown(budget) {
  const box = document.getElementById('risk-action-detail');
  const actions = budget.action_risks || [];
  box.innerHTML = `
    <div class="d-flex justify-content-between align-items-center mb-2">
      <div class="font-mono text-info fw-semibold">${escapeHtml(budget.workflow_id)}</div>
      ${budget.budget_exceeded ? renderBadge('EXCEEDED', 'badge-deny') : renderBadge('WITHIN BUDGET', 'badge-allow')}
    </div>
    <div class="small text-secondary mb-3">
      Cumulative: <span class="font-mono">${formatNumber(budget.cumulative_risk, 2)}</span> /
      <span class="font-mono">${formatNumber(budget.risk_budget, 2)}</span> ·
      Delegation Hops: <span class="font-mono">${budget.delegation_hops_observed ?? 0}</span>
    </div>
    ${
      actions.length === 0
        ? '<div class="text-muted small">No charged action risk entries for this workflow.</div>'
        : `<div class="table-responsive" style="max-height:320px;">
            <table class="table table-sm align-middle">
              <thead>
                <tr><th>Agent / Action</th><th>Base</th><th>Penalties</th><th>Total</th></tr>
              </thead>
              <tbody>
                ${actions
                  .map((a) => {
                    const penalties = Number(a.taint_penalty || 0) + Number(a.sensitivity_penalty || 0) + Number(a.trust_surcharge || 0);
                    return `
                      <tr>
                        <td>
                          <div class="small fw-semibold">${escapeHtml(a.agent_name)}</div>
                          <div class="font-mono text-muted" style="font-size:0.7rem;">${escapeHtml(a.action_type)}</div>
                        </td>
                        <td class="font-mono small">${formatNumber(a.base_risk, 1)}</td>
                        <td class="font-mono small text-warning">+${formatNumber(penalties, 2)}</td>
                        <td class="font-mono small fw-bold">${formatNumber(a.total_action_risk, 2)}</td>
                      </tr>
                    `;
                  })
                  .join('')}
              </tbody>
            </table>
          </div>`
    }
  `;
}

async function loadRiskAnalytics() {
  const banner = document.getElementById('risk-status-banner');
  banner.innerHTML = '';

  try {
    const [analytics, budgetsRes] = await Promise.all([Api.getRiskAnalytics(), Api.listRiskBudgets()]);
    const budgets = unwrapList(budgetsRes);

    document.getElementById('risk-kpi-tracked').textContent = analytics.workflows_tracked ?? budgets.length;
    document.getElementById('risk-kpi-exceeded').textContent = analytics.exceeded_budgets_count ?? 0;

    const contribEntries = Object.entries(analytics.aggregate_agent_risk || {}).sort((a, b) => b[1] - a[1]);
    if (contribEntries.length > 0) {
      document.getElementById('risk-kpi-top-agent').textContent = contribEntries[0][0];
      document.getElementById('risk-kpi-top-val').textContent = `${formatNumber(contribEntries[0][1], 2)} cumulative risk units`;
    } else {
      document.getElementById('risk-kpi-top-agent').textContent = '—';
      document.getElementById('risk-kpi-top-val').textContent = 'No agent risk recorded';
    }

    // Chart 1: Aggregate Agent Risk
    const c1 = document.getElementById('chart-agent-risk');
    const e1 = document.getElementById('chart-agent-risk-empty');
    if (contribEntries.length === 0) {
      destroyChart('chart-agent-risk');
      c1.classList.add('d-none');
      e1.classList.remove('d-none');
      renderEmptyState(e1, 'No Risk Contributions', 'Execute workflows to view per-agent cumulative risk.');
    } else {
      c1.classList.remove('d-none');
      e1.classList.add('d-none');
      renderChart('chart-agent-risk', {
        type: 'bar',
        data: {
          labels: contribEntries.map(([name]) => name),
          datasets: [{ label: 'Risk Units', data: contribEntries.map(([, val]) => val), backgroundColor: '#f59e0b', borderRadius: 6 }],
        },
        options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } } },
      });
    }

    // Chart 2: Utilization %
    const c2 = document.getElementById('chart-wf-util');
    const e2 = document.getElementById('chart-wf-util-empty');
    if (budgets.length === 0) {
      destroyChart('chart-wf-util');
      c2.classList.add('d-none');
      e2.classList.remove('d-none');
      renderEmptyState(e2, 'No Workflow Budgets', 'Workflow risk utilization will appear after simulations run.');
    } else {
      c2.classList.remove('d-none');
      e2.classList.add('d-none');
      renderChart('chart-wf-util', {
        type: 'bar',
        data: {
          labels: budgets.slice(0, 12).map((b) => b.workflow_id),
          datasets: [
            {
              label: 'Utilization %',
              data: budgets.slice(0, 12).map((b) => Math.round(Number(b.utilization_ratio || 0) * 100)),
              backgroundColor: budgets.slice(0, 12).map((b) => (b.budget_exceeded ? '#ef4444' : '#22d3ee')),
              borderRadius: 5,
            },
          ],
        },
        options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } } },
      });
    }

    const tableBox = document.getElementById('risk-budgets-table');
    if (budgets.length === 0) {
      renderEmptyState(tableBox, 'No Risk Budgets Recorded', 'Run a scenario to create a workflow risk budget.');
    } else {
      tableBox.innerHTML = `
        <div class="table-responsive">
          <table class="table table-hover align-middle">
            <thead>
              <tr><th>Workflow ID</th><th>Root Agent</th><th>Cumulative / Budget</th><th>Util %</th><th>Hops</th><th>Status</th></tr>
            </thead>
            <tbody>
              ${budgets
                .map(
                  (b, idx) => `
                  <tr data-budget-idx="${idx}" style="cursor:pointer;">
                    <td class="font-mono small text-info">${escapeHtml(b.workflow_id)}</td>
                    <td class="small">${escapeHtml(b.root_agent_name || '—')}</td>
                    <td class="font-mono small">${formatNumber(b.cumulative_risk, 2)} / ${formatNumber(b.risk_budget, 2)}</td>
                    <td class="font-mono small">${Math.round(Number(b.utilization_ratio || 0) * 100)}%</td>
                    <td class="font-mono small">${b.delegation_hops_observed ?? 0}</td>
                    <td>${b.budget_exceeded ? renderBadge('EXCEEDED', 'badge-deny') : renderBadge('OK', 'badge-allow')}</td>
                  </tr>
                `
                )
                .join('')}
            </tbody>
          </table>
        </div>
      `;
      tableBox.querySelectorAll('tr[data-budget-idx]').forEach((tr) => {
        tr.addEventListener('click', () => renderBudgetBreakdown(budgets[Number(tr.dataset.budgetIdx)]));
      });
      renderBudgetBreakdown(budgets[0]);
    }
  } catch (err) {
    renderOfflineState(banner, err);
    renderEmptyState('#risk-budgets-table', 'Risk Budgets Unavailable', 'Backend connection required.');
  }
}

document.addEventListener('DOMContentLoaded', async () => {
  await initShell({
    activePage: 'risk-analytics',
    pageTitle: 'Risk Analytics',
    pageSubtitle: 'Cumulative non-resetting workflow risk budgets and per-action penalty attribution',
    onRefresh: loadRiskAnalytics,
  });
  await loadRiskAnalytics();
});
