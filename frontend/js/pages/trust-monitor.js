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

async function loadTrustMonitor() {
  const banner = document.getElementById('trust-status-banner');
  banner.innerHTML = '';

  const agentFilter = document.getElementById('trust-filter-agent').value.trim();
  const triggerFilter = document.getElementById('trust-filter-trigger').value;

  try {
    const [analytics, historyRes] = await Promise.all([
      Api.getTrustAnalytics(),
      Api.listTrustHistory({ agent: agentFilter, trigger_event: triggerFilter }),
    ]);

    const agents = analytics.agents || [];
    const history = unwrapList(historyRes);

    const canvas = document.getElementById('chart-agent-trust');
    const emptyEl = document.getElementById('trust-chart-empty');
    if (agents.length === 0) {
      destroyChart('chart-agent-trust');
      canvas.classList.add('d-none');
      emptyEl.classList.remove('d-none');
      renderEmptyState(emptyEl, 'No Agents Available', 'Seed default agents to monitor trust scores.');
    } else {
      canvas.classList.remove('d-none');
      emptyEl.classList.add('d-none');
      renderChart('chart-agent-trust', {
        type: 'bar',
        data: {
          labels: agents.map((a) => a.name),
          datasets: [
            {
              label: 'Current Trust Score',
              data: agents.map((a) => a.trust_score),
              backgroundColor: agents.map((a) =>
                a.trust_score >= 0.65 ? '#10b981' : a.trust_score >= 0.4 ? '#f59e0b' : '#ef4444'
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

    const lb = document.getElementById('trust-leaderboard');
    if (agents.length === 0) {
      renderEmptyState(lb, 'Empty Leaderboard', 'No agents registered yet.');
    } else {
      lb.innerHTML = `
        <div class="table-responsive">
          <table class="table table-hover align-middle">
            <thead>
              <tr><th>Agent</th><th>Status</th><th>Trust</th><th>Allowed</th><th>Violations</th></tr>
            </thead>
            <tbody>
              ${agents
                .map(
                  (a) => `
                  <tr>
                    <td>
                      <div class="fw-semibold small">${escapeHtml(a.name)}</div>
                      <div class="font-mono text-muted" style="font-size:0.7rem;">${escapeHtml(a.agent_id)}</div>
                    </td>
                    <td>${renderBadge(a.status)}</td>
                    <td class="font-mono fw-bold">${formatNumber(a.trust_score, 3)}</td>
                    <td class="font-mono text-success">${a.authorized_actions_count ?? 0}</td>
                    <td class="font-mono text-danger">${a.policy_violations_count ?? 0}</td>
                  </tr>
                `
                )
                .join('')}
            </tbody>
          </table>
        </div>
      `;
    }

    const histBox = document.getElementById('trust-history-table');
    if (history.length === 0) {
      renderEmptyState(histBox, 'No Trust Updates Recorded', 'Run simulations or evaluate actions to observe adaptive trust adjustments.');
    } else {
      histBox.innerHTML = `
        <div class="table-responsive">
          <table class="table table-hover align-middle">
            <thead>
              <tr>
                <th>Agent</th>
                <th>Trigger</th>
                <th>Score Change</th>
                <th>Delta</th>
                <th>Explanation</th>
                <th>Time</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              ${history
                .map(
                  (h, idx) => `
                  <tr>
                    <td class="small fw-semibold">${escapeHtml(h.agent_name)}</td>
                    <td><span class="soc-badge badge-info">${escapeHtml(h.trigger_event)}</span></td>
                    <td class="font-mono small">${formatNumber(h.previous_score, 3)} → ${formatNumber(h.new_score, 3)}</td>
                    <td class="font-mono small ${h.delta >= 0 ? 'text-success' : 'text-danger'}">
                      ${h.delta >= 0 ? '+' : ''}${formatNumber(h.delta, 4)}
                    </td>
                    <td class="small text-secondary">${escapeHtml(h.explanation)}</td>
                    <td class="small text-muted text-nowrap">${formatDateTime(h.created_at)}</td>
                    <td>
                      <button class="btn btn-sm btn-outline-info py-0 px-2" data-trust-idx="${idx}">Factors</button>
                    </td>
                  </tr>
                `
                )
                .join('')}
            </tbody>
          </table>
        </div>
      `;
      histBox.querySelectorAll('button[data-trust-idx]').forEach((btn) => {
        btn.addEventListener('click', () => {
          const item = history[Number(btn.dataset.trustIdx)];
          document.getElementById('trust-modal-body').innerHTML = `
            <p class="small text-secondary">${escapeHtml(item.explanation)}</p>
            <div class="small fw-semibold mb-1">Factor Breakdown</div>
            <div class="json-box mb-3">${escapeHtml(JSON.stringify(item.factor_breakdown || {}, null, 2))}</div>
            <div class="small fw-semibold mb-1">Weights Snapshot</div>
            <div class="json-box">${escapeHtml(JSON.stringify(item.weights_snapshot || {}, null, 2))}</div>
          `;
          new bootstrap.Modal(document.getElementById('trustDetailModal')).show();
        });
      });
    }
  } catch (err) {
    renderOfflineState(banner, err);
    destroyChart('chart-agent-trust');
    renderEmptyState('#trust-leaderboard', 'Trust Data Unavailable', 'Backend connection required.');
    renderEmptyState('#trust-history-table', 'History Unavailable', 'Backend connection required.');
  }
}

document.addEventListener('DOMContentLoaded', async () => {
  await initShell({
    activePage: 'trust-monitor',
    pageTitle: 'Adaptive Trust Monitor',
    pageSubtitle: 'Deterministic trust scoring, factor breakdowns, and automatic status adaptation',
    onRefresh: loadTrustMonitor,
  });
  document.getElementById('btn-trust-filter').addEventListener('click', loadTrustMonitor);
  await loadTrustMonitor();
});
