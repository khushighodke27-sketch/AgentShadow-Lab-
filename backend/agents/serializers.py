"""DRF serializers for agents, synthetic resources, and inter-agent communications."""
from rest_framework import serializers

from .models import Agent, AgentCommunication, SyntheticResource


class AgentSerializer(serializers.ModelSerializer):
    parent_agent_name = serializers.CharField(source='parent_agent.name', read_only=True, default=None)
    delegation_chain = serializers.SerializerMethodField()

    class Meta:
        model = Agent
        fields = [
            'id',
            'agent_id',
            'name',
            'role',
            'description',
            'assigned_permissions',
            'trust_score',
            'status',
            'risk_history',
            'parent_agent',
            'parent_agent_name',
            'delegation_depth',
            'max_delegation_depth',
            'can_delegate',
            'max_delegations_per_workflow',
            'delegation_chain',
            'authorized_actions_count',
            'policy_violations_count',
            'suspicious_events_count',
            'denied_requests_count',
            'consecutive_denied_count',
            'safe_delegations_count',
            'unsafe_delegations_count',
            'is_system_agent',
            'created_at',
            'updated_at',
        ]
        read_only_fields = ['id', 'created_at', 'updated_at']

    def get_delegation_chain(self, obj: Agent) -> list[str]:
        return obj.get_delegation_chain()


class SyntheticResourceSerializer(serializers.ModelSerializer):
    class Meta:
        model = SyntheticResource
        fields = [
            'id',
            'resource_id',
            'name',
            'resource_type',
            'sensitivity',
            'default_trust_label',
            'content',
            'contains_malicious_payload',
            'simulated_payload_type',
            'metadata',
            'created_at',
            'updated_at',
        ]
        read_only_fields = ['id', 'created_at', 'updated_at']


class AgentCommunicationSerializer(serializers.ModelSerializer):
    sender_name = serializers.CharField(source='sender.name', read_only=True)
    recipient_name = serializers.CharField(source='recipient.name', read_only=True)

    class Meta:
        model = AgentCommunication
        fields = [
            'id',
            'workflow_id',
            'sender',
            'sender_name',
            'recipient',
            'recipient_name',
            'message_type',
            'instruction',
            'payload_summary',
            'delegation_depth',
            'metadata',
            'created_at',
        ]
        read_only_fields = ['id', 'created_at']


class DelegateRequestSerializer(serializers.Serializer):
    delegatee_id = serializers.UUIDField(required=False)
    delegatee_agent_id = serializers.CharField(required=False)
    instruction = serializers.CharField()
    workflow_id = serializers.CharField(required=False, allow_blank=True, default='')
    payload_summary = serializers.CharField(required=False, allow_blank=True, default='')

    def validate(self, attrs):
        if not attrs.get('delegatee_id') and not attrs.get('delegatee_agent_id'):
            raise serializers.ValidationError('Provide either delegatee_id (UUID) or delegatee_agent_id.')
        return attrs
