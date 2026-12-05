"""Aggregation services for Member 2 frontend dashboard and telemetry endpoints."""
from django.db.models import Avg, Count

from agents.models import Agent, AgentStatus, SyntheticResource
from agents.serializers import AgentSerializer
from audit.models import AuditLog, AuditSeverity
from audit.serializers import AuditLogSerializer
from audit.services import AuditService
from provenance.models import DataArtifact
from provenance.services import ProvenanceService
from security_engine.models import (
    ApprovalStatus,
    AuthorizationDecision,
    AuthorizationOutcome,
    TrustHistory,
    WorkflowRiskBudget,
)
from security_engine.serializers import AuthorizationDecisionSerializer, TrustHistorySerializer
from security_engine.services import PolicyConfigService
from simulations.models import WorkflowRun


class DashboardService:
    """Builds frontend-ready telemetry, graphs, and analytics payloads."""

    @staticmethod
    def get_overview() -> dict:
        agents = Agent.objects.all()
        status_counts = {
            row['status']: row['count']
            for row in agents.values('status').annotate(count=Count('id'))
        }
        avg_trust = agents.aggregate(avg=Avg('trust_score'))['avg']
        decisions = AuthorizationDecision.objects.all()
        decision_counts = {
            row['decision']: row['count']
            for row in decisions.values('decision').annotate(count=Count('id'))
        }
        pending_approvals = decisions.filter(
            decision=AuthorizationOutcome.REQUIRE_APPROVAL,
            approval_status=ApprovalStatus.PENDING,
        ).count()

        recent_alerts = AuditLog.objects.filter(
            severity__in=[AuditSeverity.HIGH, AuditSeverity.CRITICAL]
        ).select_related('agent', 'target_agent', 'resource')[:10]

        active_policy = PolicyConfigService.get_active_policy()

        return {
            'active_policy': {
                'id': str(active_policy.id),
                'name': active_policy.name,
                'enable_provenance_checks': active_policy.enable_provenance_checks,
                'enable_adaptive_trust': active_policy.enable_adaptive_trust,
                'enable_risk_budget': active_policy.enable_risk_budget,
            },
            'agents': {
                'total': agents.count(),
                'average_trust_score': round(float(avg_trust or 0.0), 4),
                'by_status': {
                    AgentStatus.ACTIVE: status_counts.get(AgentStatus.ACTIVE, 0),
                    AgentStatus.RESTRICTED: status_counts.get(AgentStatus.RESTRICTED, 0),
                    AgentStatus.SUSPENDED: status_counts.get(AgentStatus.SUSPENDED, 0),
                    AgentStatus.QUARANTINED: status_counts.get(AgentStatus.QUARANTINED, 0),
                },
            },
            'resources_count': SyntheticResource.objects.count(),
            'workflows': {
                'total': WorkflowRun.objects.count(),
                'taint_detected_count': WorkflowRun.objects.filter(taint_detected=True).count(),
            },
            'artifacts': {
                'total': DataArtifact.objects.count(),
                'tainted_count': DataArtifact.objects.filter(is_tainted=True).count(),
            },
            'decisions': {
                'total': decisions.count(),
                'ALLOW': decision_counts.get(AuthorizationOutcome.ALLOW, 0),
                'DENY': decision_counts.get(AuthorizationOutcome.DENY, 0),
                'RESTRICT': decision_counts.get(AuthorizationOutcome.RESTRICT, 0),
                'REQUIRE_APPROVAL': decision_counts.get(AuthorizationOutcome.REQUIRE_APPROVAL, 0),
                'pending_approvals': pending_approvals,
            },
            'audit_integrity': AuditService.verify_integrity_chain(),
            'recent_security_alerts': AuditLogSerializer(recent_alerts, many=True).data,
        }

    @staticmethod
    def get_trust_analytics() -> dict:
        agents = Agent.objects.select_related('parent_agent').order_by('-trust_score')
        recent_updates = TrustHistory.objects.select_related('agent').all()[:25]
        return {
            'agents': AgentSerializer(agents, many=True).data,
            'recent_trust_history': TrustHistorySerializer(recent_updates, many=True).data,
        }

    @staticmethod
    def get_risk_analytics() -> dict:
        budgets = WorkflowRiskBudget.objects.select_related('root_agent').order_by('-created_at')[:25]
        budget_summaries = []
        aggregate_agent_risk = {}
        for b in budgets:
            budget_summaries.append(
                {
                    'workflow_id': b.workflow_id,
                    'root_agent': b.root_agent.name if b.root_agent else None,
                    'risk_budget': b.risk_budget,
                    'cumulative_risk': b.cumulative_risk,
                    'remaining_budget': b.remaining_budget,
                    'utilization_ratio': b.utilization_ratio,
                    'budget_exceeded': b.budget_exceeded,
                    'delegation_hops_observed': b.delegation_hops_observed,
                    'agent_risk_contributions': b.agent_risk_contributions,
                }
            )
            for agent_name, risk_val in (b.agent_risk_contributions or {}).items():
                aggregate_agent_risk[agent_name] = round(
                    aggregate_agent_risk.get(agent_name, 0.0) + float(risk_val), 4
                )

        return {
            'workflows_tracked': len(budget_summaries),
            'exceeded_budgets_count': sum(1 for b in budget_summaries if b['budget_exceeded']),
            'aggregate_agent_risk': aggregate_agent_risk,
            'workflow_budgets': budget_summaries,
        }

    @staticmethod
    def get_pending_approvals() -> list[dict]:
        pending = AuthorizationDecision.objects.filter(
            decision=AuthorizationOutcome.REQUIRE_APPROVAL,
            approval_status=ApprovalStatus.PENDING,
        ).select_related('agent', 'target_agent', 'resource', 'artifact')
        return AuthorizationDecisionSerializer(pending, many=True).data

    @staticmethod
    def get_provenance_graph(workflow_id: str) -> dict:
        return ProvenanceService.build_workflow_provenance(workflow_id)
