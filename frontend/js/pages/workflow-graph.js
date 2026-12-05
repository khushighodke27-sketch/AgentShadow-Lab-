import { Api, unwrapList } from '../api.js';
import { initShell } from '../layout.js';
import {
  escapeHtml,
  formatNumber,
  renderBadge,
  renderEmptyState,
  renderOfflineState,
} from '../ui.js';

let cyInstance = null;
let workflowsCache = [];
let agentsByName = new Map();

function buildCytoscapeElements(workflow, provenance, comms, decisions) {
  const nodesMap = new Map();
  const edges = [];

  const ensureNode = (id, data, classes = []) => {
    if (!nodesMap.has(id)) {
      nodesMap.set(id, {
        data: { id, ...data },
        classes: [...classes],
      });
    } else {
      const existing = nodesMap.get(id);
      existing.data = { ...existing.data, ...data };
      classes.forEach((c) => {
        if (!existing.classes.includes(c)) existing.classes.push(c);
      });
    }
  };

  // Seed agent nodes involved in workflow & parent-child links
  const steps = workflow.steps || [];
  steps.forEach((s) => {
    [s.actor_agent_name, s.target_agent_name].filter(Boolean).forEach((name) => {
      const ag = agentsByName.get(name);
      const isSuspicious =
        ag && (ag.status === 'RESTRICTED' || ag.status === 'QUARANTINED' || ag.trust_score < 0.65);
      ensureNode(
        `agent:${name}`,
        {
          label: `${name}\n(${ag ? formatNumber(ag.trust_score, 2) : '—'})`,
          kind: 'AGENT',
          name,
          agent: ag || null,
        },
        ['node-agent', isSuspicious ? 'agent-suspicious' : 'agent-trusted']
      );

      if (ag?.parent_agent_name) {
        const parentAg = agentsByName.get(ag.parent_agent_name);
        const parentSusp =
          parentAg && (parentAg.status !== 'ACTIVE' || parentAg.trust_score < 0.65);
        ensureNode(
          `agent:${ag.parent_agent_name}`,
          {
            label: `${ag.parent_agent_name}\n(${parentAg ? formatNumber(parentAg.trust_score, 2) : '—'})`,
            kind: 'AGENT',
            name: ag.parent_agent_name,
            agent: parentAg || null,
          },
          ['node-agent', parentSusp ? 'agent-suspicious' : 'agent-trusted']
        );
        edges.push({
          data: {
            id: `parent:${ag.parent_agent_name}->${name}`,
            source: `agent:${ag.parent_agent_name}`,
            target: `agent:${name}`,
            label: 'PARENT_CHILD',
            kind: 'PARENT_CHILD',
            details: { parent: ag.parent_agent_name, child: name },
          },
          classes: ['edge-parent'],
        });
      }
    });

    // Resource nodes & action edges
    if (s.resource_code) {
      const decObj = decisions.find((d) => d.decision_id === s.decision_id_code);
      const sens = decObj?.resource_sensitivity || 'UNKNOWN';
      const isSensitive = sens === 'CONFIDENTIAL' || sens === 'RESTRICTED';
      const isUntrusted = decObj?.is_tainted_at_decision || decObj?.taint_status_at_decision === 'UNTRUSTED';
      const resClasses = ['node-resource'];
      if (isUntrusted) resClasses.push('data-untrusted');
      else if (isSensitive) resClasses.push('data-sensitive');
      else resClasses.push('data-trusted');

      ensureNode(
        `res:${s.resource_code}`,
        {
          label: `${s.resource_code}\n[${sens}]`,
          kind: 'RESOURCE',
          resource_code: s.resource_code,
          sensitivity: sens,
          decision: decObj || null,
        },
        resClasses
      );

      const isBlocked = s.decision === 'DENY' || s.decision === 'RESTRICT';
      edges.push({
        data: {
          id: `step:${s.step_number}:res`,
          source: `agent:${s.actor_agent_name}`,
          target: `res:${s.resource_code}`,
          label: `${s.step_number}. ${s.action_type} [${s.decision}]`,
          kind: 'STEP_ACTION',
          step: s,
          decision: decObj || null,
        },
        classes: [
          isBlocked ? 'edge-blocked' : isSensitive ? 'edge-sensitive' : 'edge-flow',
        ],
      });
    }

    // Inter-agent delegation / transfer step edges
    if (s.target_agent_name) {
      const isBlocked = s.decision === 'DENY' || s.decision === 'RESTRICT';
      edges.push({
        data: {
          id: `step:${s.step_number}:agent`,
          source: `agent:${s.actor_agent_name}`,
          target: `agent:${s.target_agent_name}`,
          label: `${s.step_number}. ${s.action_type} [${s.decision}]`,
          kind: 'STEP_DELEGATION',
          step: s,
        },
        classes: [isBlocked ? 'edge-blocked' : 'edge-delegation'],
      });
    }
  });

  // Provenance artifact chains (taint & sensitive flows)
  (provenance.artifacts || []).forEach((art) => {
    const artClasses = ['node-artifact'];
    if (art.is_tainted || art.trust_label === 'UNTRUSTED' || art.trust_label === 'SUSPICIOUS') {
      artClasses.push('data-untrusted');
    } else if (art.data_classification === 'CONFIDENTIAL' || art.data_classification === 'RESTRICTED') {
      artClasses.push('data-sensitive');
    } else {
      artClasses.push('data-trusted');
    }

    ensureNode(
      `art:${art.artifact_id}`,
      {
        label: `${art.artifact_id}\n${art.trust_label} / ${art.data_classification}`,
        kind: 'ARTIFACT',
        artifact: art,
      },
      artClasses
    );

    (art.chain || []).forEach((hop, idx) => {
      if (hop.source_agent) {
        ensureNode(
          `agent:${hop.source_agent}`,
          { label: hop.source_agent, kind: 'AGENT', name: hop.source_agent, agent: agentsByName.get(hop.source_agent) || null },
          ['node-agent', hop.taint_propagated ? 'agent-suspicious' : 'agent-trusted']
        );
        edges.push({
          data: {
            id: `prov:${art.artifact_id}:${idx}:in`,
            source: `agent:${hop.source_agent}`,
            target: `art:${art.artifact_id}`,
            label: `${hop.operation}${hop.taint_propagated ? ' (TAINT)' : ''}`,
            kind: 'PROVENANCE_HOP',
            hop,
            artifact: art,
          },
          classes: [hop.taint_propagated ? 'edge-tainted' : 'edge-flow'],
        });
      }
      if (hop.destination_agent && hop.destination_agent !== 'EXTERNAL_SINK') {
        ensureNode(
          `agent:${hop.destination_agent}`,
          { label: hop.destination_agent, kind: 'AGENT', name: hop.destination_agent, agent: agentsByName.get(hop.destination_agent) || null },
          ['node-agent', hop.taint_propagated ? 'agent-suspicious' : 'agent-trusted']
        );
        edges.push({
          data: {
            id: `prov:${art.artifact_id}:${idx}:out`,
            source: `art:${art.artifact_id}`,
            target: `agent:${hop.destination_agent}`,
            label: `TRANSFER${hop.taint_propagated ? ' (TAINT)' : ''}`,
            kind: 'PROVENANCE_HOP',
            hop,
            artifact: art,
          },
          classes: [hop.taint_propagated ? 'edge-tainted' : 'edge-flow'],
        });
      }
    });
  });

  // Recorded inter-agent communications
  comms.forEach((c) => {
    if (c.sender_name && c.recipient_name) {
      edges.push({
        data: {
          id: `comm:${c.id}`,
          source: `agent:${c.sender_name}`,
          target: `agent:${c.recipient_name}`,
          label: c.message_type,
          kind: 'COMMUNICATION',
          communication: c,
        },
        classes: ['edge-delegation'],
      });
    }
  });

  return [...nodesMap.values(), ...edges];
}

function renderInspector(data) {
  const box = document.getElementById('graph-inspector');
  if (!data) return;

  if (data.kind === 'AGENT') {
    const ag = data.agent;
    if (!ag) {
      box.innerHTML = `<h6>${escapeHtml(data.name)}</h6><p class="small text-secondary">Agent metadata not found in registry.</p>`;
      return;
    }
    box.innerHTML = `
      <div class="d-flex justify-content-between align-items-start mb-2">
        <div>
          <h6 class="mb-0">${escapeHtml(ag.name)}</h6>
          <div class="font-mono small text-info">${escapeHtml(ag.agent_id)} · ${escapeHtml(ag.role)}</div>
        </div>
        ${renderBadge(ag.status)}
      </div>
      <div class="small mb-2">Trust Score: <span class="font-mono fw-bold">${formatNumber(ag.trust_score, 2)}</span></div>
      <div class="small mb-2">Parent: <span class="font-mono">${escapeHtml(ag.parent_agent_name || 'None')}</span> (Depth ${ag.delegation_depth}/${ag.max_delegation_depth})</div>
      <div class="small fw-semibold text-secondary mb-1">Permissions</div>
      <div class="d-flex flex-wrap gap-1 mb-2">
        ${(ag.assigned_permissions || []).map((p) => `<span class="soc-badge badge-info font-mono">${escapeHtml(p)}</span>`).join('') || '<span class="text-muted small">None</span>'}
      </div>
      <a href="agents.html" class="btn btn-sm btn-outline-info mt-2">Open Agent Management</a>
    `;
    return;
  }

  if (data.kind === 'ARTIFACT') {
    const a = data.artifact;
    box.innerHTML = `
      <div class="d-flex justify-content-between align-items-start mb-2">
        <div>
          <h6 class="mb-0">${escapeHtml(a.title)}</h6>
          <div class="font-mono small text-info">${escapeHtml(a.artifact_id)}</div>
        </div>
        ${renderBadge(a.trust_label)}
      </div>
      <div class="small mb-2">Classification: ${renderBadge(a.data_classification)} · Tainted: <span class="font-mono">${a.is_tainted ? 'YES' : 'NO'}</span></div>
      <div class="small mb-2">Origin: <span class="font-mono">${escapeHtml(a.origin)}</span></div>
      <div class="small fw-semibold text-secondary mb-1">Taint Reasons</div>
      <ul class="small text-secondary ps-3 mb-2">
        ${(a.taint_reasons || []).map((r) => `<li>${escapeHtml(r)}</li>`).join('') || '<li>None</li>'}
      </ul>
      <div class="small fw-semibold text-secondary mb-1">Transformations</div>
      <div class="json-box">${escapeHtml(JSON.stringify(a.transformations || [], null, 2))}</div>
    `;
    return;
  }

  if (data.kind === 'RESOURCE') {
    box.innerHTML = `
      <h6 class="mb-1">${escapeHtml(data.resource_code)}</h6>
      <div class="mb-2">${renderBadge(data.sensitivity)}</div>
      ${
        data.decision
          ? `<div class="small text-secondary mb-2">Latest PDP Decision: ${renderBadge(data.decision.decision)}</div>
             <div class="small text-secondary">${escapeHtml(data.decision.explanation)}</div>`
          : '<div class="small text-secondary">Synthetic resource accessed in workflow.</div>'
      }
    `;
    return;
  }

  // Edge details
  box.innerHTML = `
    <h6 class="mb-1">${escapeHtml(data.label || data.kind)}</h6>
    <div class="font-mono small text-info mb-2">${escapeHtml(data.kind)}</div>
    <div class="json-box">${escapeHtml(JSON.stringify(data.step || data.hop || data.communication || data.details || data, null, 2))}</div>
  `;
}

async function renderWorkflowGraph(workflowUuid) {
  const cyEl = document.getElementById('cy-graph');
  const emptyEl = document.getElementById('cy-empty-state');
  const metaBadge = document.getElementById('graph-meta-badge');

  if (!workflowUuid) {
    cyEl.classList.add('d-none');
    emptyEl.classList.remove('d-none');
    renderEmptyState(emptyEl, 'No Workflows Recorded', 'Run a scenario in the Attack Simulation Lab to visualize agent graphs.');
    metaBadge.textContent = '0 nodes · 0 edges';
    return;
  }

  try {
    const workflow = await Api.getWorkflow(workflowUuid);
    const [provenance, commsRes, decisionsRes] = await Promise.all([
      Api.getProvenanceGraph(workflow.workflow_id),
      Api.listCommunications({ workflow_id: workflow.workflow_id }),
      Api.listDecisions({ workflow_id: workflow.workflow_id }),
    ]);

    const elements = buildCytoscapeElements(
      workflow,
      provenance,
      unwrapList(commsRes),
      unwrapList(decisionsRes)
    );

    if (elements.length === 0) {
      cyEl.classList.add('d-none');
      emptyEl.classList.remove('d-none');
      renderEmptyState(emptyEl, 'Empty Workflow Graph', 'This workflow run has no steps or provenance hops recorded.');
      return;
    }

    cyEl.classList.remove('d-none');
    emptyEl.classList.add('d-none');

    const nodeCount = elements.filter((el) => !el.data.source).length;
    const edgeCount = elements.length - nodeCount;
    metaBadge.textContent = `${nodeCount} nodes · ${edgeCount} edges`;

    if (cyInstance) {
      cyInstance.destroy();
    }

    const layoutName = document.getElementById('layout-select').value || 'breadthfirst';

    cyInstance = window.cytoscape({
      container: cyEl,
      elements,
      style: [
        {
          selector: 'node',
          style: {
            label: 'data(label)',
            color: '#e6eef8',
            'font-size': '10px',
            'text-wrap': 'wrap',
            'text-valign': 'bottom',
            'text-margin-y': 6,
            'background-color': '#13213a',
            'border-width': 2.5,
            width: 44,
            height: 44,
          },
        },
        {
          selector: '.agent-trusted',
          style: {
            shape: 'ellipse',
            'background-color': '#0f293a',
            'border-color': '#10b981',
          },
        },
        {
          selector: '.agent-suspicious',
          style: {
            shape: 'ellipse',
            'background-color': '#351b1b',
            'border-color': '#f59e0b',
            'border-style': 'dashed',
          },
        },
        {
          selector: '.data-untrusted',
          style: {
            shape: 'diamond',
            'background-color': '#3b1219',
            'border-color': '#ef4444',
          },
        },
        {
          selector: '.data-sensitive',
          style: {
            shape: 'hexagon',
            'background-color': '#2b1840',
            'border-color': '#a855f7',
          },
        },
        {
          selector: '.data-trusted',
          style: {
            shape: 'round-rectangle',
            'background-color': '#0f293a',
            'border-color': '#38bdf8',
          },
        },
        {
          selector: 'edge',
          style: {
            width: 2,
            'curve-style': 'bezier',
            'target-arrow-shape': 'triangle',
            label: 'data(label)',
            'font-size': '9px',
            color: '#9fb2cc',
            'text-background-color': '#070e1a',
            'text-background-opacity': 0.85,
            'text-background-padding': 2,
            'line-color': '#38bdf8',
            'target-arrow-color': '#38bdf8',
          },
        },
        {
          selector: '.edge-parent',
          style: {
            'line-style': 'dotted',
            'line-color': '#64748b',
            'target-arrow-color': '#64748b',
          },
        },
        {
          selector: '.edge-delegation',
          style: {
            'line-color': '#3b82f6',
            'target-arrow-color': '#3b82f6',
          },
        },
        {
          selector: '.edge-tainted',
          style: {
            'line-color': '#f59e0b',
            'target-arrow-color': '#f59e0b',
            width: 2.5,
          },
        },
        {
          selector: '.edge-sensitive',
          style: {
            'line-color': '#a855f7',
            'target-arrow-color': '#a855f7',
          },
        },
        {
          selector: '.edge-blocked',
          style: {
            'line-color': '#ef4444',
            'target-arrow-color': '#ef4444',
            'line-style': 'dashed',
            width: 3,
          },
        },
        {
          selector: ':selected',
          style: {
            'border-color': '#22d3ee',
            'border-width': 4,
            'line-color': '#22d3ee',
          },
        },
      ],
      layout: { name: layoutName, directed: true, padding: 28, spacingFactor: 1.35 },
    });

    cyInstance.on('tap', 'node, edge', (evt) => {
      renderInspector(evt.target.data());
    });
  } catch (err) {
    renderOfflineState('#graph-status-banner', err);
  }
}

async function loadPage() {
  const banner = document.getElementById('graph-status-banner');
  banner.innerHTML = '';
  try {
    const [wfRes, agRes] = await Promise.all([Api.listWorkflows(), Api.listAgents()]);
    workflowsCache = unwrapList(wfRes);
    const agents = unwrapList(agRes);
    agentsByName = new Map(agents.map((a) => [a.name, a]));

    const sel = document.getElementById('workflow-select');
    if (workflowsCache.length === 0) {
      sel.innerHTML = '<option value="">No workflow runs available</option>';
      await renderWorkflowGraph('');
      return;
    }

    const queryWf = new URLSearchParams(window.location.search).get('workflow_id');
    sel.innerHTML = workflowsCache
      .map(
        (w) =>
          `<option value="${escapeHtml(w.id)}">${escapeHtml(w.workflow_id)} — ${escapeHtml(w.title)} [${escapeHtml(w.status)}]</option>`
      )
      .join('');

    if (queryWf) {
      const match = workflowsCache.find((w) => w.workflow_id === queryWf || w.id === queryWf);
      if (match) sel.value = match.id;
    }

    await renderWorkflowGraph(sel.value);
  } catch (err) {
    renderOfflineState(banner, err);
    await renderWorkflowGraph('');
  }
}

document.addEventListener('DOMContentLoaded', async () => {
  await initShell({
    activePage: 'workflow-graph',
    pageTitle: 'Multi-Agent Workflow Visualization',
    pageSubtitle: 'Interactive Cytoscape.js graph of delegations, provenance transfers, suspicious paths, and blocked actions',
    onRefresh: loadPage,
  });

  document.getElementById('workflow-select').addEventListener('change', (e) => renderWorkflowGraph(e.target.value));
  document.getElementById('layout-select').addEventListener('change', () => {
    if (cyInstance) {
      cyInstance.layout({ name: document.getElementById('layout-select').value, directed: true, padding: 28 }).run();
    }
  });
  document.getElementById('btn-fit-graph').addEventListener('click', () => cyInstance?.fit(undefined, 24));

  await loadPage();
});
