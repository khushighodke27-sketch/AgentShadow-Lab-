import { Api, unwrapList } from '../api.js';
import { initShell, refreshTopbarStatus } from '../layout.js';
import {
  escapeHtml,
  formatDateTime,
  formatNumber,
  renderBadge,
  renderEmptyState,
  renderOfflineState,
  showToast,
} from '../ui.js';

async function loadDecisionsPage() {
  const banner = document.getElementById('dec-status-banner');
  banner.innerHTML = '';

  const filters = {
    workflow_id: document.getElementById('dec-filter-wf').value.trim(),
    decision: document.getElementById('dec-filter-outcome').value,
  };

  try {
    const [agentsRes, resourcesRes, policiesRes, decisionsRes] = await Promise.all([
      Api.listAgents(),
      Api.listResources(),
      Api.listPolicies(),
      Api.listDecisions(filters),
    ]);

    const agents = unwrapList(agentsRes);
    const resources = unwrapList(resourcesRes);
    const policies = unwrapList(policiesRes);
    const decisions = unwrapList(decisionsRes);

    const agSel = document.getElementById('eval-agent');
    agSel.innerHTML = agents.map((a) => `<option value="${escapeHtml(a.agent_id)}">${escapeHtml(a.name)} (${escapeHtml(a.agent_id)})</option>`).join('');

    const resSel = document.getElementById('eval-resource');
    resSel.innerHTML = `<option value="">None</option>${resources
      .map((r) => `<option value="${escapeHtml(r.resource_id)}">${escapeHtml(r.resource_id)} [${escapeHtml(r.sensitivity)}]</option>`)
      .join('')}`;

    // Policies table
    const polBox = document.getElementById('policies-table-container');
    if (policies.length === 0) {
      renderEmptyState(polBox, 'No Policies Found', 'Bootstrap the backend to initialize default policies.');
    } else {
      polBox.innerHTML = `
        <div class="table-responsive">
          <table class="table table-hover align-middle">
            <thead>
              <tr><th>Policy</th><th>Provenance</th><th>Adaptive Trust</th><th>Risk Budget</th><th>Status</th><th></th></tr>
            </thead>
            <tbody>
              ${policies
                .map(
                  (p) => `
                  <tr>
                    <td>
                      <div class="fw-semibold small">${escapeHtml(p.name)}</div>
                      <div class="text-muted" style="font-size:0.72rem;">Budget: ${p.default_workflow_risk_budget}</div>
                    </td>
                    <td>${p.enable_provenance_checks ? '<span class="soc-badge badge-allow">ON</span>' : '<span class="soc-badge badge-neutral">OFF</span>'}</td>
                    <td>${p.enable_adaptive_trust ? '<span class="soc-badge badge-allow">ON</span>' : '<span class="soc-badge badge-neutral">OFF</span>'}</td>
                    <td>${p.enable_risk_budget ? '<span class="soc-badge badge-allow">ON</span>' : '<span class="soc-badge badge-neutral">OFF</span>'}</td>
                    <td>${p.is_active ? renderBadge('ACTIVE', 'badge-approval') : renderBadge('INACTIVE', 'badge-neutral')}</td>
                    <td>
                      ${p.is_active ? '' : `<button class="btn btn-sm btn-outline-info py-0 px-2" data-activate-policy="${escapeHtml(p.id)}">Activate</button>`}
                    </td>
                  </tr>
                `
                )
                .join('')}
            </tbody>
          </table>
        </div>
      `;
      polBox.querySelectorAll('button[data-activate-policy]').forEach((btn) => {
        btn.addEventListener('click', async () => {
          try {
            await Api.activatePolicy(btn.dataset.activatePolicy);
            showToast('Security policy activated.', 'success');
            await refreshTopbarStatus();
            await loadDecisionsPage();
          } catch (err) {
            showToast(`Activation failed: ${err.message}`, 'danger');
          }
        });
      });
    }

    // Decisions table
    const decBox = document.getElementById('decisions-table-container');
    if (decisions.length === 0) {
      renderEmptyState(decBox, 'No Authorization Decisions', 'Evaluate an action or run a simulation to populate the PDP ledger.');
    } else {
      decBox.innerHTML = `
        <div class="table-responsive">
          <table class="table table-hover align-middle">
            <thead>
              <tr>
                <th>Decision ID</th>
                <th>Outcome</th>
                <th>Agent</th>
                <th>Action / Resource</th>
                <th>Trust / Taint</th>
                <th>Risk</th>
                <th>Time</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              ${decisions
                .map(
                  (d, idx) => `
                  <tr>
                    <td class="font-mono small">${escapeHtml(d.decision_id)}</td>
                    <td>${renderBadge(d.decision)}</td>
                    <td class="small fw-semibold">${escapeHtml(d.agent_name)}</td>
                    <td>
                      <div class="font-mono small">${escapeHtml(d.action_type)}</div>
                      <div class="text-muted font-mono" style="font-size:0.7rem;">${escapeHtml(d.resource_code || '—')}</div>
                    </td>
                    <td class="small">
                      <span class="font-mono">${formatNumber(d.trust_score_at_decision, 2)}</span>
                      ${d.is_tainted_at_decision ? '<span class="soc-badge badge-untrusted ms-1">TAINT</span>' : ''}
                    </td>
                    <td class="font-mono small">+${formatNumber(d.action_risk, 2)}</td>
                    <td class="small text-muted text-nowrap">${formatDateTime(d.created_at)}</td>
                    <td><button class="btn btn-sm btn-outline-info py-0 px-2" data-dec-idx="${idx}">Inspect</button></td>
                  </tr>
                `
                )
                .join('')}
            </tbody>
          </table>
        </div>
      `;
      decBox.querySelectorAll('button[data-dec-idx]').forEach((btn) => {
        btn.addEventListener('click', () => {
          const item = decisions[Number(btn.dataset.decIdx)];
          document.getElementById('decision-modal-body').innerHTML = `
            <div class="d-flex justify-content-between align-items-center mb-2">
              <span class="font-mono text-info">${escapeHtml(item.decision_id)}</span>
              ${renderBadge(item.decision)}
            </div>
            <p class="small">${escapeHtml(item.explanation)}</p>
            <div class="small fw-semibold mb-1">Triggered Rules</div>
            <div class="json-box mb-3">${escapeHtml(JSON.stringify(item.triggered_rules || [], null, 2))}</div>
            <div class="small fw-semibold mb-1">Restrictions Applied</div>
            <div class="json-box">${escapeHtml(JSON.stringify(item.restrictions_applied || [], null, 2))}</div>
          `;
          new bootstrap.Modal(document.getElementById('decisionDetailModal')).show();
        });
      });
    }
  } catch (err) {
    renderOfflineState(banner, err);
    renderEmptyState('#policies-table-container', 'Policies Unavailable', 'Backend connection required.');
    renderEmptyState('#decisions-table-container', 'Decisions Unavailable', 'Backend connection required.');
  }
}

document.addEventListener('DOMContentLoaded', async () => {
  await initShell({
    activePage: 'decisions',
    pageTitle: 'Authorization Decision Center',
    pageSubtitle: 'Central Policy Decision Point (PDP) evaluation, rules inspection, and active security policies',
    onRefresh: loadDecisionsPage,
  });

  document.getElementById('btn-dec-filter').addEventListener('click', loadDecisionsPage);

  document.getElementById('evaluate-action-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      const res = await Api.evaluateAction({
        agent_id: fd.get('agent_id'),
        action_type: fd.get('action_type'),
        resource_id: fd.get('resource_id'),
        workflow_id: fd.get('workflow_id'),
        instruction: fd.get('instruction'),
      });
      document.getElementById('eval-result-box').innerHTML = `
        <div class="p-2 rounded border border-secondary-subtle small">
          <div class="d-flex justify-content-between align-items-center mb-1">
            <span class="font-mono text-info">${escapeHtml(res.decision_id)}</span>
            ${renderBadge(res.decision)}
          </div>
          <div class="text-secondary">${escapeHtml(res.explanation)}</div>
        </div>
      `;
      showToast(`PDP evaluated action: ${res.decision}`, 'info');
      await refreshTopbarStatus();
      await loadDecisionsPage();
    } catch (err) {
      showToast(`Evaluation error: ${err.message}`, 'danger');
    }
  });

  await loadDecisionsPage();
});
