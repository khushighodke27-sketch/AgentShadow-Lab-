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

async function loadApprovals() {
  const banner = document.getElementById('approvals-status-banner');
  banner.innerHTML = '';

  try {
    const [pendingRes, approvedRes, rejectedRes] = await Promise.all([
      Api.getPendingApprovals(),
      Api.listDecisions({ approval_status: 'APPROVED' }),
      Api.listDecisions({ approval_status: 'REJECTED' }),
    ]);

    const pending = unwrapList(pendingRes);
    const resolved = [...unwrapList(approvedRes), ...unwrapList(rejectedRes)].sort(
      (a, b) => new Date(b.resolved_at || b.created_at) - new Date(a.resolved_at || a.created_at)
    );

    document.getElementById('pending-count-badge').textContent = `${pending.length} pending`;

    const pendingBox = document.getElementById('pending-approvals-list');
    if (pending.length === 0) {
      renderEmptyState(pendingBox, 'No Pending Approvals', 'High-risk actions requiring operator sign-off will appear here.');
    } else {
      pendingBox.innerHTML = pending
        .map(
          (item) => `
          <div class="border border-secondary-subtle rounded p-3 mb-3">
            <div class="d-flex flex-wrap justify-content-between align-items-start gap-2 mb-2">
              <div>
                <span class="font-mono text-info fw-semibold">${escapeHtml(item.decision_id)}</span>
                <span class="ms-2 fw-semibold">${escapeHtml(item.agent_name)} → ${escapeHtml(item.action_type)}</span>
              </div>
              <div class="d-flex gap-2">
                ${item.is_tainted_at_decision ? '<span class="soc-badge badge-untrusted">TAINTED CONTEXT</span>' : ''}
                ${renderBadge(item.approval_status)}
              </div>
            </div>
            <div class="small text-secondary mb-2">${escapeHtml(item.explanation)}</div>
            <div class="small text-muted mb-3 font-mono">
              Workflow: ${escapeHtml(item.workflow_id || '—')} · Resource: ${escapeHtml(item.resource_code || '—')} ·
              Trust: ${formatNumber(item.trust_score_at_decision, 2)} · Action Risk: +${formatNumber(item.action_risk, 2)}
            </div>
            <div class="d-flex flex-wrap gap-2 align-items-center">
              <input type="text" class="form-control form-control-sm flex-grow-1" style="max-width:380px;" placeholder="Reviewer notes (optional)" id="notes-${escapeHtml(item.id)}" />
              <button class="btn btn-sm btn-success" data-resolve-id="${escapeHtml(item.id)}" data-approve="true">
                <i class="bi bi-check-lg me-1"></i>Approve
              </button>
              <button class="btn btn-sm btn-danger" data-resolve-id="${escapeHtml(item.id)}" data-approve="false">
                <i class="bi bi-x-lg me-1"></i>Reject
              </button>
            </div>
          </div>
        `
        )
        .join('');

      pendingBox.querySelectorAll('button[data-resolve-id]').forEach((btn) => {
        btn.addEventListener('click', async () => {
          const id = btn.dataset.resolveId;
          const approve = btn.dataset.approve === 'true';
          const notes = document.getElementById(`notes-${id}`)?.value || '';
          try {
            await Api.resolveDecision(id, { approve, reviewer_notes: notes });
            showToast(`Decision ${approve ? 'approved' : 'rejected'}.`, approve ? 'success' : 'warning');
            await refreshTopbarStatus();
            await loadApprovals();
          } catch (err) {
            showToast(`Resolution failed: ${err.message}`, 'danger');
          }
        });
      });
    }

    const resolvedBox = document.getElementById('resolved-approvals-table');
    if (resolved.length === 0) {
      renderEmptyState(resolvedBox, 'No Resolved Approvals Yet', 'Approved or rejected operator decisions will be archived here.');
    } else {
      resolvedBox.innerHTML = `
        <div class="table-responsive">
          <table class="table table-hover align-middle">
            <thead>
              <tr><th>Decision ID</th><th>Agent / Action</th><th>Status</th><th>Reviewer Notes</th><th>Resolved At</th></tr>
            </thead>
            <tbody>
              ${resolved
                .map(
                  (r) => `
                  <tr>
                    <td class="font-mono small">${escapeHtml(r.decision_id)}</td>
                    <td class="small">${escapeHtml(r.agent_name)} · <span class="font-mono">${escapeHtml(r.action_type)}</span></td>
                    <td>${renderBadge(r.approval_status)}</td>
                    <td class="small text-secondary">${escapeHtml(r.reviewer_notes || '—')}</td>
                    <td class="small text-muted">${formatDateTime(r.resolved_at || r.created_at)}</td>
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
    renderOfflineState(banner, err);
    renderEmptyState('#pending-approvals-list', 'Approvals Unavailable', 'Backend connection required.');
    renderEmptyState('#resolved-approvals-table', 'History Unavailable', 'Backend connection required.');
  }
}

document.addEventListener('DOMContentLoaded', async () => {
  await initShell({
    activePage: 'approvals',
    pageTitle: 'Human Approval Center',
    pageSubtitle: 'Review and resolve high-risk multi-agent operations flagged for operator sign-off',
    onRefresh: loadApprovals,
  });
  await loadApprovals();
});
