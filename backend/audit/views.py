"""DRF views for inspecting security audit logs and verifying hash-chain integrity."""
from rest_framework import viewsets
from rest_framework.decorators import action
from rest_framework.response import Response

from config.utils import build_identifier_query

from .models import AuditLog
from .permissions import AuditReadOnlyOrAppendPermission
from .serializers import AuditLogSerializer
from .services import AuditService


class AuditLogViewSet(viewsets.ReadOnlyModelViewSet):
    """Filterable, tamper-evident security audit log API."""

    queryset = AuditLog.objects.select_related('agent', 'target_agent', 'resource').all()
    serializer_class = AuditLogSerializer
    permission_classes = [AuditReadOnlyOrAppendPermission]

    def get_queryset(self):
        queryset = super().get_queryset()
        workflow_id = self.request.query_params.get('workflow_id')
        severity = self.request.query_params.get('severity')
        event_type = self.request.query_params.get('event_type')
        decision = self.request.query_params.get('decision')
        agent_param = self.request.query_params.get('agent')

        if workflow_id:
            queryset = queryset.filter(workflow_id=workflow_id)
        if severity:
            queryset = queryset.filter(severity=severity)
        if event_type:
            queryset = queryset.filter(event_type=event_type)
        if decision:
            queryset = queryset.filter(decision=decision)
        if agent_param:
            queryset = queryset.filter(
                build_identifier_query(agent_param, ('agent__agent_id', 'agent__name'), pk_field='agent__id')
            )
        return queryset

    @action(detail=False, methods=['get'], url_path='verify-integrity')
    def verify_integrity(self, request):
        """Verify the SHA-256 hash chain across all audit log entries."""
        return Response(AuditService.verify_integrity_chain())
