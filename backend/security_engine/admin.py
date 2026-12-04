"""Admin registration for security_engine app."""
from django.contrib import admin

from .models import (
    ActionRiskRecord,
    AuthorizationDecision,
    SecurityPolicyConfig,
    TrustHistory,
    WorkflowRiskBudget,
)


@admin.register(SecurityPolicyConfig)
class SecurityPolicyConfigAdmin(admin.ModelAdmin):
    list_display = (
        'name',
        'is_active',
        'enable_provenance_checks',
        'enable_adaptive_trust',
        'enable_risk_budget',
        'default_workflow_risk_budget',
    )


@admin.register(TrustHistory)
class TrustHistoryAdmin(admin.ModelAdmin):
    list_display = ('agent', 'trigger_event', 'previous_score', 'new_score', 'delta', 'created_at')
    list_filter = ('trigger_event',)


@admin.register(WorkflowRiskBudget)
class WorkflowRiskBudgetAdmin(admin.ModelAdmin):
    list_display = ('workflow_id', 'cumulative_risk', 'risk_budget', 'budget_exceeded', 'delegation_hops_observed')
    list_filter = ('budget_exceeded',)


@admin.register(ActionRiskRecord)
class ActionRiskRecordAdmin(admin.ModelAdmin):
    list_display = ('budget', 'agent', 'action_type', 'total_action_risk', 'cumulative_risk_after', 'risk_charged')


@admin.register(AuthorizationDecision)
class AuthorizationDecisionAdmin(admin.ModelAdmin):
    list_display = ('decision_id', 'workflow_id', 'agent', 'action_type', 'decision', 'approval_status', 'action_risk')
    list_filter = ('decision', 'approval_status', 'is_tainted_at_decision')
