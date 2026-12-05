/**
 * AgentShadow X — Shared UI Helpers, Badges, States & Chart Lifecycle
 */

export function escapeHtml(value) {
  if (value === null || value === undefined) return '';
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function formatDateTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return escapeHtml(iso);
  return d.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function formatNumber(val, decimals = 2) {
  if (val === null || val === undefined || Number.isNaN(Number(val))) return '—';
  return Number(val).toFixed(decimals);
}

const BADGE_CLASS_MAP = {
  // Decisions
  ALLOW: 'badge-allow',
  DENY: 'badge-deny',
  RESTRICT: 'badge-restrict',
  REQUIRE_APPROVAL: 'badge-approval',
  // Agent status
  ACTIVE: 'badge-active',
  RESTRICTED: 'badge-restricted',
  SUSPENDED: 'badge-suspended',
  QUARANTINED: 'badge-quarantined',
  // Trust & taint
  TRUSTED: 'badge-trusted',
  UNTRUSTED: 'badge-untrusted',
  SUSPICIOUS: 'badge-suspicious',
  SENSITIVE: 'badge-sensitive',
  // Classifications
  PUBLIC: 'badge-allow',
  INTERNAL: 'badge-info',
  CONFIDENTIAL: 'badge-restrict',
  // Workflow / Approval status
  COMPLETED: 'badge-completed',
  BLOCKED: 'badge-blocked',
  PAUSED_FOR_APPROVAL: 'badge-paused',
  RUNNING: 'badge-running',
  PENDING: 'badge-pending',
  APPROVED: 'badge-approved',
  REJECTED: 'badge-rejected',
  FAILED: 'badge-failed',
  // Audit severities
  INFO: 'badge-info',
  LOW: 'badge-low',
  MEDIUM: 'badge-medium',
  HIGH: 'badge-high',
  CRITICAL: 'badge-critical',
};

export function renderBadge(value, customClass = '') {
  if (!value) return '<span class="soc-badge badge-neutral">—</span>';
  const key = String(value).toUpperCase();
  const cls = customClass || BADGE_CLASS_MAP[key] || 'badge-neutral';
  return `<span class="soc-badge ${cls}">${escapeHtml(value)}</span>`;
}

export function renderOfflineState(container, err, { retryFnName = '' } = {}) {
  const el = typeof container === 'string' ? document.querySelector(container) : container;
  if (!el) return;
  const msg = err?.message || 'Backend API is currently unreachable.';
  el.innerHTML = `
    <div class="state-panel offline">
      <i class="bi bi-cloud-slash"></i>
      <h6 class="mb-1 text-light">Backend Connection Unavailable</h6>
      <p class="text-secondary small mb-3">${escapeHtml(msg)}</p>
      <div class="d-flex justify-content-center gap-2 flex-wrap">
        <a href="login.html" class="btn btn-sm btn-outline-info">Configure API Connection</a>
        ${retryFnName ? `<button class="btn btn-sm btn-primary" data-retry-trigger="${escapeHtml(retryFnName)}">Retry</button>` : ''}
      </div>
    </div>
  `;
}

export function renderEmptyState(container, title, subtitle = '') {
  const el = typeof container === 'string' ? document.querySelector(container) : container;
  if (!el) return;
  el.innerHTML = `
    <div class="state-panel">
      <i class="bi bi-inbox"></i>
      <h6 class="mb-1 text-light">${escapeHtml(title)}</h6>
      ${subtitle ? `<p class="text-secondary small mb-0">${escapeHtml(subtitle)}</p>` : ''}
    </div>
  `;
}

export function showToast(message, variant = 'info') {
  let stack = document.getElementById('soc-toast-stack');
  if (!stack) {
    stack = document.createElement('div');
    stack.id = 'soc-toast-stack';
    stack.className = 'soc-toast-stack';
    document.body.appendChild(stack);
  }
  const toast = document.createElement('div');
  const iconMap = {
    success: 'bi-check-circle-fill text-success',
    danger: 'bi-exclamation-octagon-fill text-danger',
    warning: 'bi-exclamation-triangle-fill text-warning',
    info: 'bi-info-circle-fill text-info',
  };
  toast.className = 'soc-toast d-flex align-items-start gap-2';
  toast.innerHTML = `
    <i class="bi ${iconMap[variant] || iconMap.info} mt-1"></i>
    <div class="flex-grow-1">${escapeHtml(message)}</div>
  `;
  stack.appendChild(toast);
  setTimeout(() => toast.remove(), 4200);
}

const chartRegistry = new Map();

export function renderChart(canvasId, config) {
  if (typeof window.Chart === 'undefined') return null;
  const canvas = document.getElementById(canvasId);
  if (!canvas) return null;

  if (chartRegistry.has(canvasId)) {
    chartRegistry.get(canvasId).destroy();
    chartRegistry.delete(canvasId);
  }

  window.Chart.defaults.color = '#9fb2cc';
  window.Chart.defaults.borderColor = 'rgba(148, 163, 184, 0.12)';
  window.Chart.defaults.font.family = "'Inter', -apple-system, sans-serif";

  const chart = new window.Chart(canvas.getContext('2d'), config);
  chartRegistry.set(canvasId, chart);
  return chart;
}

export function destroyChart(canvasId) {
  if (chartRegistry.has(canvasId)) {
    chartRegistry.get(canvasId).destroy();
    chartRegistry.delete(canvasId);
  }
}

export function downloadTextFile(filename, content, mimeType = 'application/json') {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

