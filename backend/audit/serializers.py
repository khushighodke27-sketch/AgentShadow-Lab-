"""DRF serializers for security audit logs."""
from rest_framework import serializers

from .models import AuditLog


class AuditLogSerializer(serializers.ModelSerializer):
    agent_name = serializers.CharField(source='agent.name', read_only=True, default=None)
    target_agent_name = serializers.CharField(source='target_agent.name', read_only=True, default=None)
    resource_code = serializers.CharField(source='resource.resource_id', read_only=True, default=None)

    class Meta:
        model = AuditLog
        fields = [
            'id',
            'event_id',
            'sequence_number',
            'event_type',
            'severity',
            'workflow_id',
            'agent',
            'agent_name',
            'target_agent',
            'target_agent_name',
            'resource',
            'resource_code',
            'decision',
            'summary',
            'details',
            'previous_hash',
            'integrity_hash',
            'created_at',
        ]
        read_only_fields = fields
