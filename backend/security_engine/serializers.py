"""DRF serializers for security policies, adaptive trust, risk budgets, and PDP decisions."""
from rest_framework import serializers

from .models import (
    ActionRiskRecord,
    AuthorizationDecision,
    SecurityPolicyConfig,
    TrustHistory,
    WorkflowRiskBudget,
)


class SecurityPolicyConfigSerializer(serializers.ModelSerializer):
    class Meta:
        model = SecurityPolicyConfig
        fields = [
            'id',
            'name',
            'description',
            'is_active',
            'enable_provenance_checks',
            'enable_adaptive_trust',
            'enable_risk_budget',
            'risk_weights',
            'taint_risk_penalty',
            'sensitive_external_penalty',
            'low_trust_risk_multiplier',
            'trust_weights',
            'default_workflow_risk_budget',
            'budget_warning_ratio',
            'budget_exceeded_action',
            'restricted_trust_threshold',
            'quarantine_trust_threshold',
            'confidential_min_trust',
            'external_send_min_trust',
            'created_at',
            'updated_at',
        ]
        read_only_fields = ['id', 'created_at', 'updated_at']


class TrustHistorySerializer(serializers.ModelSerializer):
    agent_name = serializers.CharField(source='agent.name', read_only=True)
    agent_id_code = serializers.CharField(source='agent.agent_id', read_only=True)

    class Meta:
        model = TrustHistory
        fields = [
            'id',
            'agent',
            'agent_name',
            'agent_id_code',
            'workflow_id',
            'trigger_event',
            'previous_score',
            'new_score',
            'delta',
            'factor_breakdown',
            'weights_snapshot',
            'explanation',
            'created_at',
        ]
        read_only_fields = ['id', 'created_at']


class ActionRiskRecordSerializer(serializers.ModelSerializer):
    agent_name = serializers.CharField(source='agent.name', read_only=True)

    class Meta:
        model = ActionRiskRecord
        fields = [
            'id',
            'agent',
            'agent_name',
            'action_type',
            'base_risk',
            'taint_penalty',
            'sensitivity_penalty',
            'trust_surcharge',
            'total_action_risk',
            'cumulative_risk_after',
            'remaining_budget_after',
            'risk_charged',
            'breakdown',
            'created_at',
        ]


class WorkflowRiskBudgetSerializer(serializers.ModelSerializer):
    root_agent_name = serializers.CharField(source='root_agent.name', read_only=True, default=None)
    remaining_budget = serializers.FloatField(read_only=True)
    utilization_ratio = serializers.FloatField(read_only=True)
    action_risks = ActionRiskRecordSerializer(many=True, read_only=True)

    class Meta:
        model = WorkflowRiskBudget
        fields = [
            'id',
            'workflow_id',
            'root_agent',
            'root_agent_name',
            'policy_config',
            'risk_budget',
            'cumulative_risk',
            'remaining_budget',
            'utilization_ratio',
            'agent_risk_contributions',
            'budget_exceeded',
            'delegation_hops_observed',
            'action_risks',
            'created_at',
            'updated_at',
        ]


class AuthorizationDecisionSerializer(serializers.ModelSerializer):
    agent_name = serializers.CharField(source='agent.name', read_only=True)
    target_agent_name = serializers.CharField(source='target_agent.name', read_only=True, default=None)
    resource_code = serializers.CharField(source='resource.resource_id', read_only=True, default=None)
    artifact_code = serializers.CharField(source='artifact.artifact_id', read_only=True, default=None)

    class Meta:
        model = AuthorizationDecision
        fields = [
            'id',
            'decision_id',
            'workflow_id',
            'agent',
            'agent_name',
            'target_agent',
            'target_agent_name',
            'resource',
            'resource_code',
            'artifact',
            'artifact_code',
            'policy_config',
            'action_type',
            'required_permission',
            'instruction',
            'decision',
            'approval_status',
            'reviewer_notes',
            'trust_score_at_decision',
            'taint_status_at_decision',
            'is_tainted_at_decision',
            'resource_sensitivity',
            'action_risk',
            'projected_cumulative_risk',
            'remaining_budget_after',
            'triggered_rules',
            'restrictions_applied',
            'explanation',
            'created_at',
            'resolved_at',
        ]


class EvaluateActionRequestSerializer(serializers.Serializer):
    agent_id = serializers.CharField()
    action_type = serializers.CharField()
    workflow_id = serializers.CharField(required=False, allow_blank=True, default='')
    resource_id = serializers.CharField(required=False, allow_blank=True, default='')
    artifact_id = serializers.CharField(required=False, allow_blank=True, default='')
    target_agent_id = serializers.CharField(required=False, allow_blank=True, default='')
    required_permission = serializers.CharField(required=False, allow_blank=True, default='')
    instruction = serializers.CharField(required=False, allow_blank=True, default='')
    risk_budget_limit = serializers.FloatField(required=False, allow_null=True, default=None)


class ResolveApprovalSerializer(serializers.Serializer):
    approve = serializers.BooleanField()
    reviewer_notes = serializers.CharField(required=False, allow_blank=True, default='')
