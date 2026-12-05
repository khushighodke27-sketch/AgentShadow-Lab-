import { Api } from '../api.js';
import { AppConfig } from '../config.js';
import { initShell, refreshTopbarStatus } from '../layout.js';
import { escapeHtml, renderBadge, showToast } from '../ui.js';

async function checkBackendHealth() {
  const badge = document.getElementById('login-conn-badge');
  const box = document.getElementById('backend-health-box');
  try {
    const health = await Api.getHealth();
    badge.className = 'soc-badge badge-active';
    badge.textContent = 'ONLINE';
    const counts = health.counts || {};
    box.innerHTML = `
      <div class="d-flex justify-content-between mb-2">
        <span class="text-secondary">Service</span>
        <span class="fw-semibold">${escapeHtml(health.service || 'AgentShadow X')}</span>
      </div>
      <div class="d-flex justify-content-between mb-2">
        <span class="text-secondary">Active Policy</span>
        <span>${renderBadge(health.active_policy || 'None', 'badge-approval')}</span>
      </div>
      <div class="row g-2 text-center mt-2">
        <div class="col-4">
          <div class="p-2 rounded border border-secondary-subtle">
            <div class="fw-bold font-mono">${counts.agents ?? 0}</div>
            <div class="text-muted" style="font-size:0.7rem;">Agents</div>
          </div>
        </div>
        <div class="col-4">
          <div class="p-2 rounded border border-secondary-subtle">
            <div class="fw-bold font-mono">${counts.resources ?? 0}</div>
            <div class="text-muted" style="font-size:0.7rem;">Resources</div>
          </div>
        </div>
        <div class="col-4">
          <div class="p-2 rounded border border-secondary-subtle">
            <div class="fw-bold font-mono">${counts.scenarios ?? 0}</div>
            <div class="text-muted" style="font-size:0.7rem;">Scenarios</div>
          </div>
        </div>
      </div>
    `;
  } catch (err) {
    badge.className = 'soc-badge badge-deny';
    badge.textContent = 'OFFLINE';
    box.innerHTML = `
      <div class="text-danger mb-1"><i class="bi bi-exclamation-triangle me-1"></i>Backend Unreachable</div>
      <div class="text-secondary">${escapeHtml(err.message)}</div>
    `;
  }
}

document.addEventListener('DOMContentLoaded', async () => {
  await initShell({
    activePage: 'login',
    pageTitle: 'Session & Platform Landing',
    pageSubtitle: 'Configure backend API endpoint, operator role, and seed simulation environment',
    onRefresh: checkBackendHealth,
  });

  const opInput = document.getElementById('input-operator-name');
  const roleInput = document.getElementById('input-role');
  const apiInput = document.getElementById('input-api-base');

  opInput.value = AppConfig.getOperatorName();
  roleInput.value = AppConfig.getRole();
  apiInput.value = AppConfig.getApiBase();

  document.getElementById('session-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    AppConfig.setOperatorName(opInput.value);
    AppConfig.setRole(roleInput.value);
    AppConfig.setApiBase(apiInput.value);
    await refreshTopbarStatus();
    await checkBackendHealth();
    showToast('Session settings saved and backend health checked.', 'success');
  });

  document.getElementById('btn-bootstrap-system').addEventListener('click', async () => {
    const btn = document.getElementById('btn-bootstrap-system');
    btn.disabled = true;
    try {
      const res = await Api.bootstrapSystem();
      showToast(res.message || 'System bootstrapped successfully.', 'success');
      await refreshTopbarStatus();
      await checkBackendHealth();
    } catch (err) {
      showToast(`Bootstrap failed: ${err.message}`, 'danger');
    } finally {
      btn.disabled = false;
    }
  });

  await checkBackendHealth();
});
