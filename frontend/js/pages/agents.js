import { Api, unwrapList } from '../api.js';
import { initShell } from '../layout.js';
import {
  escapeHtml,
  formatDateTime,
  formatNumber,
  renderBadge,
  renderEmptyState,
  renderOfflineState,
  showToast,
} from '../ui.js';

let allAgents = [];
let selectedAgentId = null;

async function loadAgents() {
  const banner = document.getElementById('agents-status-banner');
  banner.innerHTML = '';
  const role = document.getElementById('filter-role').value;
  const status = document.getElementById('filter-status').value;

  try {
    allAgents = unwrapList(await Api.listAgents({ role, status }));
    document.getElementById('agents-count-label').textContent = `${allAgents.length} agent(s)`;

    const container = document.getElementById('agents-table-container');
    if (allAgents.length === 0) {
      renderEmptyState(container, 'No Agents Found', 'Seed default agents or adjust your role/status filters.');
      return;
    }

    container.innerHTML = `
      <div class="table-responsive">
        <table class="table table-hover align-middle">
          <thead>
            <tr>
              <th>Agent</th>
              <th>Role</th>
              <th>Status</th>
              <th>Trust Score</th>
              <th>Permissions</th>
              <th>Delegation</th>
            </tr>
          </thead>
          <tbody>
            ${allAgents
              .map((a) => {
                const isSelected = a.id === selectedAgentId;
                const trustPct = Math.round(Number(a.trust_score || 0) * 100);
                const trustColor = a.trust_score >= 0.7 ? 'bg-success' : a.trust_score >= 0.4 ? 'bg-warning' : 'bg-danger';
                return `
                  <tr data-agent-uuid="${escapeHtml(a.id)}" style="cursor:pointer;" class="${isSelected ? 'table-active' : ''}">
                    <td>
                      <div class="fw-semibold">${escapeHtml(a.name)}</div>
                      <div class="font-mono text-muted" style="font-size:0.72rem;">${escapeHtml(a.agent_id)}</div>
                    </td>
                    <td class="small">${escapeHtml(a.role)}</td>
                    <td>${renderBadge(a.status)}</td>
                    <td style="min-width:110px;">
                      <div class="d-flex justify-content-between font-mono small mb-1">
                        <span>${formatNumber(a.trust_score, 2)}</span>
                      </div>
                      <div class="soc-progress"><div class="soc-progress-bar ${trustColor}" style="width:${trustPct}%;"></div></div>
                    </td>
                    <td class="font-mono small">${(a.assigned_permissions || []).length}</td>
                    <td class="small text-secondary">Depth ${a.delegation_depth}/${a.max_delegation_depth}</td>
                  </tr>
                `;
              })
              .join('')}
          </tbody>
        </table>
      </div>
    `;

    container.querySelectorAll('tr[data-agent-uuid]').forEach((row) => {
      row.addEventListener('click', () => selectAgent(row.dataset.agentUuid));
    });

    if (selectedAgentId && allAgents.some((a) => a.id === selectedAgentId)) {
      await selectAgent(selectedAgentId);
    }
  } catch (err) {
    renderOfflineState(banner, err, { retryFnName: 'agents' });
    banner.querySelector('[data-retry-trigger]')?.addEventListener('click', loadAgents);
    renderEmptyState('#agents-table-container', 'Agents Unavailable', 'Backend connection required.');
  }
}

async function selectAgent(uuid) {
  selectedAgentId = uuid;
  const detailEl = document.getElementById('agent-detail-container');
  detailEl.innerHTML = '<div class="text-center text-muted py-4">Loading agent telemetry...</div>';

  try {
    const [agent, riskHistRes, commsRes] = await Promise.all([
      Api.getAgent(uuid),
      Api.getAgentRiskHistory(uuid),
      Api.listCommunications({ sender: uuid }),
    ]);

    const perms = agent.assigned_permissions || [];
    const riskHistory = riskHistRes.risk_history || [];
    const comms = unwrapList(commsRes);
    const otherAgents = allAgents.filter((a) => a.id !== agent.id);

    detailEl.innerHTML = `
      <div class="d-flex justify-content-between align-items-start mb-3">
        <div>
          <h5 class="mb-0">${escapeHtml(agent.name)}</h5>
          <div class="font-mono small text-info">${escapeHtml(agent.agent_id)} · ${escapeHtml(agent.role)}</div>
        </div>
        ${renderBadge(agent.status)}
      </div>

      <p class="small text-secondary mb-3">${escapeHtml(agent.description || 'No description provided.')}</p>

      <div class="row g-2 text-center mb-3">
        <div class="col-4">
          <div class="p-2 rounded border border-secondary-subtle">
            <div class="fw-bold font-mono">${formatNumber(agent.trust_score, 2)}</div>
            <div class="text-muted" style="font-size:0.7rem;">Trust Score</div>
          </div>
        </div>
        <div class="col-4">
          <div class="p-2 rounded border border-secondary-subtle">
            <div class="fw-bold font-mono text-success">${agent.authorized_actions_count ?? 0}</div>
            <div class="text-muted" style="font-size:0.7rem;">Allowed Actions</div>
          </div>
        </div>
        <div class="col-4">
          <div class="p-2 rounded border border-secondary-subtle">
            <div class="fw-bold font-mono text-danger">${agent.policy_violations_count ?? 0}</div>
            <div class="text-muted" style="font-size:0.7rem;">Violations</div>
          </div>
        </div>
      </div>

      <div class="mb-3">
        <div class="small fw-semibold text-secondary mb-1">Delegation Information</div>
        <div class="small">
          Parent: <span class="font-mono">${escapeHtml(agent.parent_agent_name || 'None (Root)')}</span> ·
          Depth: <span class="font-mono">${agent.delegation_depth}/${agent.max_delegation_depth}</span> ·
          Can Delegate: <span class="font-mono">${agent.can_delegate ? 'Yes' : 'No'}</span>
        </div>
        <div class="small text-muted mt-1">
          Chain: <span class="font-mono">${escapeHtml((agent.delegation_chain || []).join(' → ') || agent.name)}</span>
        </div>
      </div>

      <div class="mb-3">
        <div class="small fw-semibold text-secondary mb-1">Assigned Permissions</div>
        <div class="d-flex flex-wrap gap-1 mb-2">
          ${perms.length ? perms.map((p) => `<span class="soc-badge badge-info font-mono">${escapeHtml(p)}</span>`).join('') : '<span class="text-muted small">None</span>'}
        </div>
      </div>

      <!-- Management Update Form -->
      <form id="update-agent-form" class="border border-secondary-subtle rounded p-3 mb-3 vstack gap-2">
        <div class="small fw-semibold text-info">Update Status &amp; Permissions</div>
        <div class="row g-2">
          <div class="col-sm-6">
            <label class="form-label mb-1">Status</label>
            <select id="edit-agent-status" class="form-select form-select-sm">
              ${['ACTIVE', 'RESTRICTED', 'SUSPENDED', 'QUARANTINED']
                .map((s) => `<option value="${s}" ${agent.status === s ? 'selected' : ''}>${s}</option>`)
                .join('')}
            </select>
          </div>
          <div class="col-sm-6">
            <label class="form-label mb-1">Max Delegation Depth</label>
            <input id="edit-agent-depth" type="number" min="0" max="10" class="form-control form-control-sm font-mono" value="${agent.max_delegation_depth}" />
          </div>
        </div>
        <div>
          <label class="form-label mb-1">Permissions (comma-separated)</label>
          <input id="edit-agent-perms" class="form-control form-control-sm font-mono" value="${escapeHtml(perms.join(', '))}" />
        </div>
        <button type="submit" class="btn btn-sm btn-primary align-self-start">Save Changes</button>
      </form>

      <!-- Delegate Task Form -->
      <form id="delegate-agent-form" class="border border-secondary-subtle rounded p-3 mb-3 vstack gap-2">
        <div class="small fw-semibold text-info">Delegate Task to Another Agent</div>
        <div class="row g-2">
          <div class="col-sm-6">
            <select id="delegate-target" class="form-select form-select-sm" required>
              <option value="">Select delegatee...</option>
              ${otherAgents.map((o) => `<option value="${escapeHtml(o.id)}">${escapeHtml(o.name)}</option>`).join('')}
            </select>
          </div>
          <div class="col-sm-6">
            <input id="delegate-wf" class="form-control form-control-sm font-mono" placeholder="WF-CUSTOM-01 (optional)" />
          </div>
        </div>
        <input id="delegate-instruction" class="form-control form-control-sm" placeholder="Delegated task instruction" required />
        <button type="submit" class="btn btn-sm btn-outline-info align-self-start">Execute Delegation</button>
      </form>

      <!-- Risk History -->
      <div class="mb-3">
        <div class="small fw-semibold text-secondary mb-1">Recent Risk History (${riskHistory.length})</div>
        ${
          riskHistory.length === 0
            ? '<div class="text-muted small">No risk events recorded for this agent yet.</div>'
            : `<div class="table-responsive" style="max-height:190px;">
                <table class="table table-sm align-middle">
                  <thead><tr><th>Action</th><th>Decision</th><th>Delta</th><th>Workflow</th></tr></thead>
                  <tbody>
                    ${[...riskHistory]
                      .reverse()
                      .slice(0, 12)
                      .map(
                        (r) => `
                        <tr>
                          <td class="font-mono small">${escapeHtml(r.action_type)}</td>
                          <td>${renderBadge(r.decision)}</td>
                          <td class="font-mono small">+${formatNumber(r.risk_delta, 2)}</td>
                          <td class="font-mono small text-muted">${escapeHtml(r.workflow_id || '—')}</td>
                        </tr>
                      `
                      )
                      .join('')}
                  </tbody>
                </table>
              </div>`
        }
      </div>

      <div class="small text-secondary mb-2">
        <strong>Outbound Delegations:</strong> ${comms.length} recorded communication(s)
        ${comms[0] ? `— latest to <span class="font-mono">${escapeHtml(comms[0].recipient_name)}</span> at ${formatDateTime(comms[0].created_at)}` : ''}
      </div>

      <div class="alert alert-dark border border-secondary-subtle small mb-0 text-secondary">
        <span class="soc-badge badge-planned me-1">Planned Backend API</span>
        Automated least-privilege permission recommendation generation is not yet exposed by the backend.
      </div>
    `;

    document.getElementById('update-agent-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const updatedPerms = document
          .getElementById('edit-agent-perms')
          .value.split(',')
          .map((s) => s.trim())
          .filter(Boolean);
        await Api.updateAgent(uuid, {
          status: document.getElementById('edit-agent-status').value,
          max_delegation_depth: Number(document.getElementById('edit-agent-depth').value),
          assigned_permissions: updatedPerms,
        });
        showToast('Agent configuration updated.', 'success');
        await loadAgents();
      } catch (err) {
        showToast(`Update failed: ${err.message}`, 'danger');
      }
    });

    document.getElementById('delegate-agent-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await Api.delegateAgent(uuid, {
          delegatee_id: document.getElementById('delegate-target').value,
          workflow_id: document.getElementById('delegate-wf').value.trim(),
          instruction: document.getElementById('delegate-instruction').value.trim(),
        });
        showToast('Delegation recorded on backend.', 'success');
        await loadAgents();
      } catch (err) {
        showToast(`Delegation rejected: ${err.message}`, 'danger');
      }
    });
  } catch (err) {
    detailEl.innerHTML = `<div class="text-danger small">${escapeHtml(err.message)}</div>`;
  }
}

document.addEventListener('DOMContentLoaded', async () => {
  await initShell({
    activePage: 'agents',
    pageTitle: 'Agent Management',
    pageSubtitle: 'Inspect simulated agent identities, permissions, trust scores, delegation bounds, and risk histories',
    onRefresh: loadAgents,
  });

  document.getElementById('filter-role').addEventListener('change', loadAgents);
  document.getElementById('filter-status').addEventListener('change', loadAgents);

  document.getElementById('btn-seed-agents').addEventListener('click', async () => {
    try {
      const res = await Api.seedAgents(false);
      showToast(res.message || 'Default agents seeded.', 'success');
      await loadAgents();
    } catch (err) {
      showToast(`Seed failed: ${err.message}`, 'danger');
    }
  });

  document.getElementById('create-agent-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const perms = String(fd.get('assigned_permissions') || '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    try {
      await Api.createAgent({
        agent_id: fd.get('agent_id'),
        name: fd.get('name'),
        role: fd.get('role'),
        trust_score: Number(fd.get('trust_score')),
        assigned_permissions: perms,
        description: fd.get('description'),
      });
      bootstrap.Modal.getInstance(document.getElementById('createAgentModal'))?.hide();
      e.target.reset();
      showToast('Simulated agent registered.', 'success');
      await loadAgents();
    } catch (err) {
      showToast(`Create failed: ${err.message}`, 'danger');
    }
  });

  await loadAgents();
});
