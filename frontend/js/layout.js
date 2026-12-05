/**
 * AgentShadow X — Reusable Sidebar, Top Navigation & Live Health Shell
 */
import { Api, unwrapList } from './api.js';
import { AppConfig, NAV_SECTIONS } from './config.js';
import { escapeHtml } from './ui.js';

export async function initShell({ activePage, pageTitle, pageSubtitle = '', onRefresh = null }) {
  const shell = document.getElementById('app-shell');
  if (!shell) return;

  const existingMain = shell.querySelector('#page-workspace');
  const workspaceHtml = existingMain ? existingMain.innerHTML : '';

  const navHtml = NAV_SECTIONS.map((section) => {
    const links = section.items
      .map((item) => {
        const activeClass = item.id === activePage ? 'active' : '';
        const badge = item.badgeId
          ? `<span id="${item.badgeId}" class="badge rounded-pill bg-info text-dark d-none">0</span>`
          : '';
        return `
          <a href="${item.href}" class="sidebar-link ${activeClass}">
            <span class="sidebar-link-main">
              <i class="bi ${item.icon}"></i>
              <span class="text-truncate">${escapeHtml(item.title)}</span>
            </span>
            ${badge}
          </a>
        `;
      })
      .join('');
    return `
      <div class="sidebar-section-label">${escapeHtml(section.label)}</div>
      ${links}
    `;
  }).join('');

  const role = AppConfig.getRole();
  const roleBadgeClass = role === 'OPERATOR' ? 'badge-approval' : 'badge-neutral';

  shell.className = 'app-shell';
  shell.innerHTML = `
    <div id="sidebar-backdrop" class="sidebar-backdrop"></div>
    <aside id="app-sidebar" class="app-sidebar" aria-label="Primary Navigation">
      <div class="sidebar-brand">
        <img src="../assets/logo.svg" alt="AgentShadow X Logo" />
        <div class="min-w-0">
          <div class="sidebar-brand-title">AgentShadow X</div>
          <div class="sidebar-brand-sub">Multi-Agent SOC</div>
        </div>
      </div>
      <nav class="sidebar-nav">${navHtml}</nav>
      <div class="sidebar-footer">
        <div class="d-flex justify-content-between align-items-center mb-1">
          <span>Session Role</span>
          <span class="soc-badge ${roleBadgeClass}">${escapeHtml(role)}</span>
        </div>
        <div class="text-truncate font-mono" style="font-size:0.7rem;" title="${escapeHtml(AppConfig.getApiBase())}">
          ${escapeHtml(AppConfig.getApiBase())}
        </div>
      </div>
    </aside>

    <div class="app-main">
      <header class="app-topbar">
        <div class="d-flex align-items-center gap-3 min-w-0">
          <button id="sidebar-toggle-btn" class="btn btn-sm btn-outline-secondary d-lg-none" type="button" aria-label="Toggle Menu">
            <i class="bi bi-list"></i>
          </button>
          <div class="min-w-0">
            <h1 class="h6 mb-0 fw-semibold text-truncate">${escapeHtml(pageTitle)}</h1>
            ${pageSubtitle ? `<div class="text-secondary small text-truncate d-none d-sm-block">${escapeHtml(pageSubtitle)}</div>` : ''}
          </div>
        </div>

        <div class="d-flex align-items-center gap-2 flex-shrink-0">
          <span id="topbar-policy-pill" class="soc-badge badge-neutral d-none d-md-inline-flex" title="Active Security Policy">
            <i class="bi bi-sliders2"></i>
            <span>Policy: —</span>
          </span>
          <a href="login.html" id="topbar-conn-pill" class="conn-pill offline" title="Backend Health Status">
            <span class="conn-dot"></span>
            <span id="topbar-conn-text">Checking...</span>
          </a>
          <button id="topbar-refresh-btn" class="btn btn-sm btn-outline-info" type="button" title="Refresh Page Data">
            <i class="bi bi-arrow-clockwise"></i>
          </button>
        </div>
      </header>

      <main id="page-workspace" class="app-content">${workspaceHtml}</main>
    </div>
  `;

  // Mobile sidebar wiring
  const sidebar = document.getElementById('app-sidebar');
  const backdrop = document.getElementById('sidebar-backdrop');
  const toggleBtn = document.getElementById('sidebar-toggle-btn');

  const closeSidebar = () => {
    sidebar?.classList.remove('open');
    backdrop?.classList.remove('open');
  };

  toggleBtn?.addEventListener('click', () => {
    sidebar?.classList.toggle('open');
    backdrop?.classList.toggle('open');
  });
  backdrop?.addEventListener('click', closeSidebar);

  // Refresh button
  const refreshBtn = document.getElementById('topbar-refresh-btn');
  refreshBtn?.addEventListener('click', async () => {
    await refreshTopbarStatus();
    if (typeof onRefresh === 'function') {
      await onRefresh();
    }
  });

  await refreshTopbarStatus();
}

export async function refreshTopbarStatus() {
  const pill = document.getElementById('topbar-conn-pill');
  const connText = document.getElementById('topbar-conn-text');
  const policyPill = document.getElementById('topbar-policy-pill');
  const approvalBadge = document.getElementById('nav-pending-approvals');

  try {
    const health = await Api.getHealth();
    pill?.classList.remove('offline');
    pill?.classList.add('online');
    if (connText) connText.textContent = 'Backend Online';
    if (policyPill) {
      policyPill.className = 'soc-badge badge-approval d-none d-md-inline-flex';
      policyPill.innerHTML = `<i class="bi bi-sliders2"></i><span>${escapeHtml(health.active_policy || 'Default')}</span>`;
    }

    try {
      const approvals = unwrapList(await Api.getPendingApprovals());
      if (approvalBadge) {
        if (approvals.length > 0) {
          approvalBadge.textContent = String(approvals.length);
          approvalBadge.classList.remove('d-none');
        } else {
          approvalBadge.classList.add('d-none');
        }
      }
    } catch {
      // Non-fatal if approvals query fails
    }

    return { online: true, health };
  } catch (err) {
    pill?.classList.remove('online');
    pill?.classList.add('offline');
    if (connText) connText.textContent = 'Backend Offline';
    if (policyPill) {
      policyPill.className = 'soc-badge badge-neutral d-none d-md-inline-flex';
      policyPill.innerHTML = '<i class="bi bi-sliders2"></i><span>Policy: Unavailable</span>';
    }
    return { online: false, error: err };
  }
}

