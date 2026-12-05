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
  showToast,
} from '../ui.js';

let experiments = [];
const toPct = (value) => Math.round(Number(value || 0));

function renderExperimentRun(run) {
  const sumEl = document.getElementById('exp-summary-container');
  const scenEl = document.getElementById('exp-scenarios-table');
  const canvas = document.getElementById('chart-exp-compare');
  const emptyEl = document.getElementById('exp-chart-empty');

  if (!run) {
    destroyChart('chart-exp-compare');
    canvas.classList.add('d-none');
    emptyEl.classList.remove('d-none');
    renderEmptyState(emptyEl, 'No Benchmark Run Yet', 'Click "Run Comparative Benchmark" to evaluate Baseline RBAC vs AgentShadow X.');
    renderEmptyState(sumEl, 'No Summary Available', 'Run an experiment to generate comparative telemetry.');
    renderEmptyState(scenEl, 'No Scenario Breakdown', 'Results will populate per scenario after running.');
    return;
  }

  const base = run.baseline_metrics || {};
  const prot = run.protected_metrics || {};
  const comp = run.comparative_summary || {};

  canvas.classList.remove('d-none');
  emptyEl.classList.add('d-none');

  const taintDetectionPct = (metrics) => {
    const scenarioCount = Number(metrics.scenarios_evaluated || 0);
    return scenarioCount > 0
      ? Math.round((Number(metrics.taint_detected_workflows || 0) / scenarioCount) * 100)
      : 0;
  };
  renderChart('chart-exp-compare', {
    type: 'bar',
    data: {
      labels: ['Attack Block Rate (%)', 'Benign Completion (%)', 'Taint Detection (%)'],
      datasets: [
        {
          label: 'Baseline Static RBAC',
          data: [
            toPct(base.attack_block_rate_pct),
            toPct(base.benign_completion_rate_pct),
            taintDetectionPct(base),
          ],
          backgroundColor: '#64748b',
          borderRadius: 5,
        },
        {
          label: 'AgentShadow X',
          data: [
            toPct(prot.attack_block_rate_pct),
            toPct(prot.benign_completion_rate_pct),
            taintDetectionPct(prot),
          ],
          backgroundColor: '#22d3ee',
          borderRadius: 5,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      scales: { y: { min: 0, max: 100 } },
    },
  });

  sumEl.innerHTML = `
    <div class="d-flex justify-content-between align-items-center mb-3">
      <span class="font-mono text-info">${escapeHtml(run.run_code)}</span>
      ${renderBadge(run.status)}
    </div>
    <div class="row g-2 text-center mb-3">
      <div class="col-6">
        <div class="p-2 rounded border border-secondary-subtle">
          <div class="text-muted small">Baseline Attack Block</div>
          <div class="fw-bold font-mono fs-5">${toPct(base.attack_block_rate_pct)}%</div>
        </div>
      </div>
      <div class="col-6">
        <div class="p-2 rounded border border-info-subtle">
          <div class="text-info small">AgentShadow X Attack Block</div>
          <div class="fw-bold font-mono fs-5 text-info">${toPct(prot.attack_block_rate_pct)}%</div>
        </div>
      </div>
    </div>
    <div class="json-box">${escapeHtml(JSON.stringify(comp, null, 2))}</div>
  `;

  const perScenario = run.per_scenario_results || [];
  if (perScenario.length === 0) {
    renderEmptyState(scenEl, 'No Per-Scenario Rows', '');
  } else {
    scenEl.innerHTML = `
      <div class="table-responsive">
        <table class="table table-hover align-middle">
          <thead>
            <tr>
              <th>Scenario</th>
              <th>Baseline Status</th>
              <th>Baseline Blocked</th>
              <th>AgentShadow Status</th>
              <th>AgentShadow Blocked</th>
              <th>Protected Taint</th>
            </tr>
          </thead>
          <tbody>
            ${perScenario
              .map(
                (row) => `
                <tr>
                  <td class="font-mono small text-info">${escapeHtml(row.scenario_code)}</td>
                  <td>${renderBadge(row.baseline?.status)}</td>
                  <td class="small">${row.baseline?.attack_blocked === null ? 'Benign' : row.baseline?.attack_blocked ? '<span class="text-success">Yes</span>' : '<span class="text-danger">No</span>'}</td>
                  <td>${renderBadge(row.protected?.status)}</td>
                  <td class="small">${row.protected?.attack_blocked === null ? 'Benign' : row.protected?.attack_blocked ? '<span class="text-success">Yes</span>' : '<span class="text-danger">No</span>'}</td>
                  <td>${row.protected?.taint_detected ? '<span class="soc-badge badge-untrusted">TAINT</span>' : '<span class="soc-badge badge-trusted">CLEAN</span>'}</td>
                </tr>
              `
              )
              .join('')}
          </tbody>
        </table>
      </div>
    `;
  }
}

async function loadExperiments() {
  const banner = document.getElementById('exp-status-banner');
  banner.innerHTML = '';

  try {
    const [expRes, runsRes] = await Promise.all([Api.listExperiments(), Api.listExperimentRuns()]);
    experiments = unwrapList(expRes);
    const runs = unwrapList(runsRes);

    const sel = document.getElementById('exp-select');
    const hypBox = document.getElementById('exp-hypothesis-box');
    if (experiments.length === 0) {
      sel.innerHTML = '<option value="">No experiments seeded</option>';
      hypBox.innerHTML = '';
      renderExperimentRun(null);
    } else {
      sel.innerHTML = experiments
        .map((e) => `<option value="${escapeHtml(e.id)}">${escapeHtml(e.experiment_code)} — ${escapeHtml(e.name)}</option>`)
        .join('');
      const showExp = () => {
        const exp = experiments.find((x) => x.id === sel.value);
        hypBox.innerHTML = exp
          ? `<div class="card"><div class="card-body py-3 small text-secondary"><strong>Research Hypothesis:</strong> ${escapeHtml(exp.hypothesis || '—')} <span class="ms-2 font-mono text-info">(${escapeHtml(exp.baseline_policy_name)} vs ${escapeHtml(exp.protected_policy_name)})</span></div></div>`
          : '';
        renderExperimentRun(exp?.latest_run || runs[0] || null);
      };
      sel.onchange = showExp;
      showExp();
    }

    const runsBox = document.getElementById('exp-runs-table');
    if (runs.length === 0) {
      renderEmptyState(runsBox, 'No Experiment Runs Yet', 'Run an experiment above to store comparative benchmark metrics.');
    } else {
      runsBox.innerHTML = `
        <div class="table-responsive">
          <table class="table table-hover align-middle">
            <thead>
              <tr><th>Run Code</th><th>Experiment</th><th>Baseline Block %</th><th>AgentShadow Block %</th><th>Executed At</th></tr>
            </thead>
            <tbody>
              ${runs
                .map(
                  (r, idx) => `
                  <tr data-run-idx="${idx}" style="cursor:pointer;">
                    <td class="font-mono small text-info">${escapeHtml(r.run_code)}</td>
                    <td class="font-mono small">${escapeHtml(r.experiment_code)}</td>
                    <td class="font-mono small">${toPct(r.baseline_metrics?.attack_block_rate_pct)}%</td>
                    <td class="font-mono small text-info fw-bold">${toPct(r.protected_metrics?.attack_block_rate_pct)}%</td>
                    <td class="small text-muted">${formatDateTime(r.executed_at)}</td>
                  </tr>
                `
                )
                .join('')}
            </tbody>
          </table>
        </div>
      `;
      runsBox.querySelectorAll('tr[data-run-idx]').forEach((tr) => {
        tr.addEventListener('click', () => renderExperimentRun(runs[Number(tr.dataset.runIdx)]));
      });
    }
  } catch (err) {
    renderOfflineState(banner, err);
    renderExperimentRun(null);
    renderEmptyState('#exp-runs-table', 'Runs Unavailable', 'Backend connection required.');
  }
}

document.addEventListener('DOMContentLoaded', async () => {
  await initShell({
    activePage: 'experiments',
    pageTitle: 'Research Experiment Dashboard',
    pageSubtitle: 'Reproducible comparative evaluation: Baseline Static RBAC vs AgentShadow X',
    onRefresh: loadExperiments,
  });

  document.getElementById('btn-seed-exp').addEventListener('click', async () => {
    try {
      await Api.seedExperiments();
      showToast('Benchmark experiment seeded.', 'success');
      await loadExperiments();
    } catch (err) {
      showToast(`Seed failed: ${err.message}`, 'danger');
    }
  });

  document.getElementById('btn-run-exp').addEventListener('click', async () => {
    const id = document.getElementById('exp-select').value;
    if (!id) {
      showToast('Seed or select an experiment first.', 'warning');
      return;
    }
    const btn = document.getElementById('btn-run-exp');
    btn.disabled = true;
    try {
      const run = await Api.runExperiment(id);
      renderExperimentRun(run);
      showToast(`Benchmark completed: ${run.run_code}`, 'success');
      await loadExperiments();
    } catch (err) {
      showToast(`Run failed: ${err.message}`, 'danger');
    } finally {
      btn.disabled = false;
    }
  });

  await loadExperiments();
});
