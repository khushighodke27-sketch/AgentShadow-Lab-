"""DRF views for managing simulated agents, synthetic resources, and communications."""
from django.shortcuts import get_object_or_404
from rest_framework import status, viewsets
from rest_framework.decorators import action
from rest_framework.response import Response

from .models import Agent, AgentCommunication, SyntheticResource
from .permissions import IsSecurityOperatorOrReadOnly
from .serializers import (
    AgentCommunicationSerializer,
    AgentSerializer,
    DelegateRequestSerializer,
    SyntheticResourceSerializer,
)
from .services import AgentRegistryService, DelegationError


class AgentViewSet(viewsets.ModelViewSet):
    """CRUD and lifecycle actions for simulated AI agents."""

    queryset = Agent.objects.select_related('parent_agent').all()
    serializer_class = AgentSerializer
    permission_classes = [IsSecurityOperatorOrReadOnly]

    def get_queryset(self):
        queryset = super().get_queryset()
        role = self.request.query_params.get('role')
        agent_status = self.request.query_params.get('status')
        if role:
            queryset = queryset.filter(role=role)
        if agent_status:
            queryset = queryset.filter(status=agent_status)
        return queryset

    @action(detail=False, methods=['post'])
    def seed(self, request):
        """Seed the 5 default simulated AI agents and default synthetic resources."""
        reset_existing = bool(request.data.get('reset', False))
        agents = AgentRegistryService.seed_default_agents(reset_existing=reset_existing)
        resources = AgentRegistryService.seed_default_resources(reset_existing=reset_existing)
        return Response(
            {
                'message': 'Default agents and synthetic resources seeded.',
                'agents_count': len(agents),
                'resources_count': len(resources),
                'agents': AgentSerializer(agents, many=True).data,
            },
            status=status.HTTP_200_OK,
        )

    @action(detail=True, methods=['post'])
    def delegate(self, request, pk=None):
        """Delegate a simulated task from this agent to a target delegatee agent."""
        delegator = self.get_object()
        serializer = DelegateRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data

        if data.get('delegatee_id'):
            delegatee = get_object_or_404(Agent, id=data['delegatee_id'])
        else:
            delegatee = get_object_or_404(Agent, agent_id=data['delegatee_agent_id'])

        try:
            comm = AgentRegistryService.record_delegation(
                delegator=delegator,
                delegatee=delegatee,
                instruction=data['instruction'],
                workflow_id=data.get('workflow_id', ''),
                payload_summary=data.get('payload_summary', ''),
            )
        except DelegationError as exc:
            return Response({'detail': str(exc)}, status=status.HTTP_400_BAD_REQUEST)

        return Response(
            {
                'communication': AgentCommunicationSerializer(comm).data,
                'delegatee': AgentSerializer(delegatee).data,
            },
            status=status.HTTP_201_CREATED,
        )

    @action(detail=True, methods=['get'], url_path='risk-history')
    def risk_history(self, request, pk=None):
        """Return the risk history entries recorded for this agent."""
        agent = self.get_object()
        return Response(
            {
                'agent_id': agent.agent_id,
                'name': agent.name,
                'trust_score': agent.trust_score,
                'status': agent.status,
                'risk_history': agent.risk_history,
            }
        )


class SyntheticResourceViewSet(viewsets.ModelViewSet):
    """CRUD endpoints for synthetic simulation resources."""

    queryset = SyntheticResource.objects.all()
    serializer_class = SyntheticResourceSerializer
    permission_classes = [IsSecurityOperatorOrReadOnly]

    def get_queryset(self):
        queryset = super().get_queryset()
        sensitivity = self.request.query_params.get('sensitivity')
        trust_label = self.request.query_params.get('trust_label')
        resource_type = self.request.query_params.get('resource_type')
        if sensitivity:
            queryset = queryset.filter(sensitivity=sensitivity)
        if trust_label:
            queryset = queryset.filter(default_trust_label=trust_label)
        if resource_type:
            queryset = queryset.filter(resource_type=resource_type)
        return queryset


class AgentCommunicationViewSet(viewsets.ModelViewSet):
    """Endpoints for inspecting and recording inter-agent communications."""

    queryset = AgentCommunication.objects.select_related('sender', 'recipient').all()
    serializer_class = AgentCommunicationSerializer
    permission_classes = [IsSecurityOperatorOrReadOnly]

    def get_queryset(self):
        queryset = super().get_queryset()
        workflow_id = self.request.query_params.get('workflow_id')
        sender_id = self.request.query_params.get('sender')
        recipient_id = self.request.query_params.get('recipient')
        if workflow_id:
            queryset = queryset.filter(workflow_id=workflow_id)
        if sender_id:
            queryset = queryset.filter(sender_id=sender_id)
        if recipient_id:
            queryset = queryset.filter(recipient_id=recipient_id)
        return queryset
