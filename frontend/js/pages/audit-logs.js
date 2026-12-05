import { Api, unwrapList } from '../api.js';
import { initShell } from '../layout.js';
import {
  escapeHtml,
  formatDateTime,
  renderBadge,
  renderEmptyState,
  renderOfflineState,
  showToast,
} from '../ui.js';

async function verifyChain() {
  const txt = document.getElementById('integrity-summary-text');
  try {
    const res = await Api.verifyAuditIntegrity();
    if (res.is_valid) {
      txt.innerHTML = `${renderBadge('VALID CHAIN', 'badge-allow')} Verified <strong>${res.total_records ?? 0}</strong> hash-chained record(s) with zero tampering detected.`;
    } else {
      txt.innerHTML = `${renderBadge('INTEGRITY FAILURE', 'badge-critical')} Chain mismatch detected across ${res.total_records ?? 0} records.`;
    }
  } catch (err) {
    txt.innerHTML = `<span class="text-danger">${escapeHtml(err.message)}</span>`;
  }
}

async function loadAuditLogs() {
  const banner = document.getElementById('audit-status-banner');
  banner.innerHTML = '';

  const filters = {
    workflow_id: document.getElementById('audit-filter-wf').value.trim(),
    agent: document.getElementById('audit-filter-agent').value.trim(),
    severity: document.getElementById('audit-filter-sev').value,
    event_type: document.getElementById('audit-filter-type').value,
  };

  try {
    await verifyChain();
    const logs = unwrapList(await Api.listAuditLogs(filters));
    document.getElementById('audit-count-label').textContent = `${logs.length} record(s)`;

    const box = document.getElementById('audit-table-container');
    if (logs.length === 0) {
      renderEmptyState(box, 'No Audit Records Found', 'Adjust filters or execute simulations to generate audit entries.');
      return;
    }

    box.innerHTML = `
      <div class="table-responsive">
        <table class="table table-hover align-middle">
          <thead>
            <tr>
              <th>#</th>
              <th>Severity</th>
              <th>Event Type</th>
              <th>Agent</th>
              <th>Summary</th>
              <th>Hash (Prefix)</th>
              <th>Timestamp</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            ${logs
              .map(
                (l, idx) => `
                <tr>
                  <td class="font-mono small text-muted">${l.sequence_number}</td>
                  <td>${renderBadge(l.severity)}</td>
                  <td class="font-mono small">${escapeHtml(l.event_type)}</td>
                  <td class="small">${escapeHtml(l.agent_name || '—')}</td>
                  <td class="small">${escapeHtml(l.summary)}</td>
                  <td class="font-mono small text-info">${escapeHtml(String(l.integrity_hash || '').slice(0, 12))}…</td>
                  <td class="small text-muted text-nowrap">${formatDateTime(l.created_at)}</td>
                  <td><button class="btn btn-sm btn-outline-info py-0 px-2" data-audit-idx="${idx}">Forensics</button></td>
                </tr>
              `
              )
              .join('')}
          </tbody>
        </table>
      </div>
    `;

    box.querySelectorAll('button[data-audit-idx]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const l = logs[Number(btn.dataset.auditIdx)];
        document.getElementById('audit-modal-body').innerHTML = `
          <div class="d-flex justify-content-between align-items-center mb-2">
            <span class="font-mono text-info">${escapeHtml(l.event_id)} (Seq #${l.sequence_number})</span>
            ${renderBadge(l.severity)}
          </div>
          <p class="small">${escapeHtml(l.summary)}</p>
          <div class="small mb-2"><strong>Previous Hash:</strong> <code class="text-secondary">${escapeHtml(l.previous_hash)}</code></div>
          <div class="small mb-3"><strong>Integrity Hash:</strong> <code class="text-info">${escapeHtml(l.integrity_hash)}</code></div>
          <div class="small fw-semibold mb-1">Payload Details</div>
          <div class="json-box">${escapeHtml(JSON.stringify(l.details || {}, null, 2))}</div>
        `;
        new bootstrap.Modal(document.getElementById('auditDetailModal')).show();
      });
    });
  } catch (err) {
    renderOfflineState(banner, err);
    renderEmptyState('#audit-table-container', 'Audit Stream Unavailable', 'Backend connection required.');
  }
}

document.addEventListener('DOMContentLoaded', async () => {
  await initShell({
    activePage: 'audit-logs',
    pageTitle: 'Audit Logs & Forensics',
    pageSubtitle: 'Tamper-evident SHA-256 hash-chained security events and forensic payload inspection',
    onRefresh: loadAuditLogs,
  });

  document.getElementById('btn-audit-filter').addEventListener('click', loadAuditLogs);
  document.getElementById('btn-verify-integrity').addEventListener('click', async () => {
    await verifyChain();
    showToast('Audit hash-chain integrity check completed.', 'info');
  });

  await loadAuditLogs();
});
