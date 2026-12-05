"""DRF views for security policies, trust history, risk budgets, and the central PDP."""
from rest_framework import status, viewsets
from rest_framework.decorators import action
from rest_framework.response import Response

from agents.models import Agent, SyntheticResource
from config.utils import build_identifier_query, resolve_object_by_identifier
from provenance.models import DataArtifact

from .models import AuthorizationDecision, SecurityPolicyConfig, TrustHistory, WorkflowRiskBudget
from .permissions import SecurityAdminOrReadOnly
from .serializers import (
    AuthorizationDecisionSerializer,
    EvaluateActionRequestSerializer,
    ResolveApprovalSerializer,
    SecurityPolicyConfigSerializer,
    TrustHistorySerializer,
    WorkflowRiskBudgetSerializer,
)
from .services import PolicyDecisionPoint


def _resolve_agent(identifier: str) -> Agent:
    return resolve_object_by_identifier(Agent, identifier, ('agent_id', 'name'))


class SecurityPolicyConfigViewSet(viewsets.ModelViewSet):
    """Manage configurable security weights, thresholds, and engine toggles."""

    queryset = SecurityPolicyConfig.objects.all()
    serializer_class = SecurityPolicyConfigSerializer
    permission_classes = [SecurityAdminOrReadOnly]

    @action(detail=True, methods=['post'])
    def activate(self, request, pk=None):
        """Mark this policy configuration as the sole active policy."""
        policy = self.get_object()
        SecurityPolicyConfig.objects.exclude(id=policy.id).update(is_active=False)
        policy.is_active = True
        policy.save(update_fields=['is_active', 'updated_at'])
        return Response(SecurityPolicyConfigSerializer(policy).data)


class TrustHistoryViewSet(viewsets.ReadOnlyModelViewSet):
    """Inspect deterministic trust score updates and factor breakdowns."""

    queryset = TrustHistory.objects.select_related('agent').all()
    serializer_class = TrustHistorySerializer
    permission_classes = [SecurityAdminOrReadOnly]

    def get_queryset(self):
        queryset = super().get_queryset()
        agent_id = self.request.query_params.get('agent')
        workflow_id = self.request.query_params.get('workflow_id')
        trigger_event = self.request.query_params.get('trigger_event')
        if agent_id:
            queryset = queryset.filter(
                build_identifier_query(agent_id, ('agent__agent_id', 'agent__name'), pk_field='agent__id')
            )
        if workflow_id:
            queryset = queryset.filter(workflow_id=workflow_id)
        if trigger_event:
            queryset = queryset.filter(trigger_event=trigger_event)
        return queryset


class WorkflowRiskBudgetViewSet(viewsets.ReadOnlyModelViewSet):
    """Inspect cumulative workflow risk budgets and per-agent/per-action breakdowns."""

    queryset = WorkflowRiskBudget.objects.select_related('root_agent', 'policy_config').prefetch_related(
        'action_risks__agent'
    ).all()
    serializer_class = WorkflowRiskBudgetSerializer
    permission_classes = [SecurityAdminOrReadOnly]

    def get_queryset(self):
        queryset = super().get_queryset()
        workflow_id = self.request.query_params.get('workflow_id')
        exceeded = self.request.query_params.get('budget_exceeded')
        if workflow_id:
            queryset = queryset.filter(workflow_id=workflow_id)
        if exceeded is not None:
            queryset = queryset.filter(budget_exceeded=exceeded.lower() in ('1', 'true', 'yes'))
        return queryset


class AuthorizationDecisionViewSet(viewsets.ReadOnlyModelViewSet):
    """Central Policy Decision Point (PDP) endpoint for action evaluation and approval resolution."""

    queryset = AuthorizationDecision.objects.select_related(
        'agent', 'target_agent', 'resource', 'artifact', 'policy_config'
    ).all()
    serializer_class = AuthorizationDecisionSerializer
    permission_classes = [SecurityAdminOrReadOnly]

    def get_queryset(self):
        queryset = super().get_queryset()
        workflow_id = self.request.query_params.get('workflow_id')
        decision = self.request.query_params.get('decision')
        approval_status = self.request.query_params.get('approval_status')
        if workflow_id:
            queryset = queryset.filter(workflow_id=workflow_id)
        if decision:
            queryset = queryset.filter(decision=decision)
        if approval_status:
            queryset = queryset.filter(approval_status=approval_status)
        return queryset

    @action(detail=False, methods=['post'])
    def evaluate(self, request):
        """Evaluate an agent action request through the central Policy Decision Point."""
        serializer = EvaluateActionRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data

        agent = _resolve_agent(data['agent_id'])
        target_agent = _resolve_agent(data['target_agent_id']) if data.get('target_agent_id') else None
        resource = (
            resolve_object_by_identifier(SyntheticResource, data['resource_id'], ('resource_id',))
            if data.get('resource_id')
            else None
        )
        artifact = (
            resolve_object_by_identifier(DataArtifact, data['artifact_id'], ('artifact_id',))
            if data.get('artifact_id')
            else None
        )

        decision_obj = PolicyDecisionPoint.evaluate_action(
            agent=agent,
            action_type=data['action_type'],
            workflow_id=data.get('workflow_id', ''),
            resource=resource,
            artifact=artifact,
            target_agent=target_agent,
            required_permission=data.get('required_permission') or None,
            instruction=data.get('instruction', ''),
            risk_budget_limit=data.get('risk_budget_limit'),
        )
        return Response(
            AuthorizationDecisionSerializer(decision_obj).data,
            status=status.HTTP_201_CREATED,
        )

    @action(detail=True, methods=['post'])
    def resolve(self, request, pk=None):
        """Approve or reject a REQUIRE_APPROVAL decision."""
        decision_obj = self.get_object()
        serializer = ResolveApprovalSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        try:
            updated = PolicyDecisionPoint.resolve_approval(
                decision_obj=decision_obj,
                approve=serializer.validated_data['approve'],
                reviewer_notes=serializer.validated_data.get('reviewer_notes', ''),
            )
        except ValueError as exc:
            return Response({'detail': str(exc)}, status=status.HTTP_400_BAD_REQUEST)

        return Response(AuthorizationDecisionSerializer(updated).data)
