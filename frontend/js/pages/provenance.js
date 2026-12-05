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

async function inspectArtifactChain(id) {
  const detail = document.getElementById('prov-chain-detail');
  detail.innerHTML = '<div class="text-center text-muted py-4">Loading lineage chain...</div>';
  try {
    const chain = await Api.getArtifactChain(id);
    detail.innerHTML = `
      <div class="d-flex justify-content-between align-items-start mb-2">
        <div>
          <h6 class="mb-0">${escapeHtml(chain.title)}</h6>
          <div class="font-mono small text-info">${escapeHtml(chain.artifact_id)} · ${escapeHtml(chain.workflow_id || '—')}</div>
        </div>
        <div class="d-flex gap-1">
          ${renderBadge(chain.data_classification)}
          ${renderBadge(chain.trust_label)}
        </div>
      </div>

      <div class="small text-secondary mb-2">
        <strong>Origin:</strong> <span class="font-mono">${escapeHtml(chain.origin)}</span>
      </div>

      <div class="mb-3">
        <div class="small fw-semibold text-secondary mb-1">Taint Reasons</div>
        ${
          (chain.taint_reasons || []).length
            ? `<ul class="small text-warning ps-3 mb-0">${chain.taint_reasons.map((r) => `<li>${escapeHtml(r)}</li>`).join('')}</ul>`
            : '<div class="small text-success">No taint markers detected.</div>'
        }
      </div>

      <div class="small fw-semibold text-secondary mb-2">Lineage Hops (${chain.chain_length})</div>
      <div style="max-height:260px; overflow:auto;">
        ${(chain.chain || [])
          .map(
            (hop) => `
            <div class="step-timeline-item ${hop.taint_propagated ? 'step-deny' : 'step-allow'}">
              <div class="d-flex justify-content-between small">
                <span class="font-mono fw-semibold">#${hop.sequence_number} ${escapeHtml(hop.operation)}</span>
                ${renderBadge(hop.trust_label)}
              </div>
              <div class="small text-secondary">
                ${escapeHtml(hop.source_agent || 'ORIGIN')} → ${escapeHtml(hop.destination_agent || 'EXTERNAL_SINK')}
              </div>
              <div class="small text-muted">${escapeHtml(hop.parent_instruction || '')}</div>
            </div>
          `
          )
          .join('')}
      </div>
    `;
  } catch (err) {
    detail.innerHTML = `<div class="text-danger small">${escapeHtml(err.message)}</div>`;
  }
}

async function loadProvenance() {
  const banner = document.getElementById('prov-status-banner');
  banner.innerHTML = '';

  const filters = {
    workflow_id: document.getElementById('prov-filter-wf').value.trim(),
    trust_label: document.getElementById('prov-filter-label').value,
    is_tainted: document.getElementById('prov-filter-tainted').value,
  };

  try {
    const [artRes, recRes] = await Promise.all([
      Api.listArtifacts(filters),
      Api.listProvenanceRecords({ workflow_id: filters.workflow_id, trust_label: filters.trust_label }),
    ]);

    const artifacts = unwrapList(artRes);
    const records = unwrapList(recRes);

    const artBox = document.getElementById('prov-artifacts-table');
    if (artifacts.length === 0) {
      renderEmptyState(artBox, 'No Tracked Artifacts', 'Ingest a resource or run a simulation to generate provenance artifacts.');
    } else {
      artBox.innerHTML = `
        <div class="table-responsive" style="max-height:420px;">
          <table class="table table-hover align-middle">
            <thead>
              <tr>
                <th>Artifact</th>
                <th>Classification</th>
                <th>Trust</th>
                <th>Tainted</th>
                <th>Workflow</th>
              </tr>
            </thead>
            <tbody>
              ${artifacts
                .map(
                  (a) => `
                  <tr data-art-id="${escapeHtml(a.id)}" style="cursor:pointer;">
                    <td>
                      <div class="font-mono small text-info">${escapeHtml(a.artifact_id)}</div>
                      <div class="small">${escapeHtml(a.title)}</div>
                    </td>
                    <td>${renderBadge(a.data_classification)}</td>
                    <td>${renderBadge(a.trust_label)}</td>
                    <td>${a.is_tainted ? '<span class="soc-badge badge-untrusted">YES</span>' : '<span class="soc-badge badge-trusted">NO</span>'}</td>
                    <td class="font-mono small text-muted">${escapeHtml(a.workflow_id || '—')}</td>
                  </tr>
                `
                )
                .join('')}
            </tbody>
          </table>
        </div>
      `;
      artBox.querySelectorAll('tr[data-art-id]').forEach((tr) => {
        tr.addEventListener('click', () => inspectArtifactChain(tr.dataset.artId));
      });
    }

    const recBox = document.getElementById('prov-records-table');
    if (records.length === 0) {
      renderEmptyState(recBox, 'No Provenance Records', 'Transfers and ingestions will appear here.');
    } else {
      recBox.innerHTML = `
        <div class="table-responsive">
          <table class="table table-hover align-middle">
            <thead>
              <tr>
                <th>Record ID</th>
                <th>Operation</th>
                <th>Source → Destination</th>
                <th>Trust / Classification</th>
                <th>Taint Propagated</th>
                <th>Timestamp</th>
              </tr>
            </thead>
            <tbody>
              ${records
                .slice(0, 40)
                .map(
                  (r) => `
                  <tr>
                    <td class="font-mono small">${escapeHtml(r.record_id)}</td>
                    <td class="font-mono small">${escapeHtml(r.operation)}</td>
                    <td class="small">${escapeHtml(r.source_agent_name || 'ORIGIN')} → ${escapeHtml(r.destination_agent_name || 'EXTERNAL')}</td>
                    <td>${renderBadge(r.trust_label)} ${renderBadge(r.data_classification)}</td>
                    <td>${r.taint_propagated ? '<span class="soc-badge badge-untrusted">TAINTED</span>' : '<span class="soc-badge badge-trusted">CLEAN</span>'}</td>
                    <td class="small text-muted">${formatDateTime(r.transferred_at)}</td>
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
    renderEmptyState('#prov-artifacts-table', 'Artifacts Unavailable', 'Backend connection required.');
    renderEmptyState('#prov-records-table', 'Records Unavailable', 'Backend connection required.');
  }
}

document.addEventListener('DOMContentLoaded', async () => {
  await initShell({
    activePage: 'provenance',
    pageTitle: 'Provenance & Taint Explorer',
    pageSubtitle: 'Inspect data lineage, taint propagation lattice labels, and transformation chains',
    onRefresh: loadProvenance,
  });

  document.getElementById('btn-prov-filter').addEventListener('click', loadProvenance);

  document.getElementById('ingest-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      const res = await Api.ingestProvenance({
        agent_id: fd.get('agent_id'),
        resource_id: fd.get('resource_id'),
        workflow_id: fd.get('workflow_id'),
        operation: fd.get('operation'),
        parent_instruction: fd.get('parent_instruction'),
      });
      bootstrap.Modal.getInstance(document.getElementById('ingestModal'))?.hide();
      showToast(`Ingested ${res.artifact?.artifact_id || 'artifact'}.`, 'success');
      await loadProvenance();
    } catch (err) {
      showToast(`Ingest failed: ${err.message}`, 'danger');
    }
  });

  await loadProvenance();
});
