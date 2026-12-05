"""Models for configurable security policies, adaptive trust, risk budgets, and PDP decisions."""
import uuid
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models

from agents.models import Agent, SyntheticResource
from provenance.models import DataArtifact


class AuthorizationOutcome(models.TextChoices):
    ALLOW = 'ALLOW', 'Allow'
    DENY = 'DENY', 'Deny'
    RESTRICT = 'RESTRICT', 'Restrict'
    REQUIRE_APPROVAL = 'REQUIRE_APPROVAL', 'Require Approval'


class ApprovalStatus(models.TextChoices):
    NOT_REQUIRED = 'NOT_REQUIRED', 'Not Required'
    PENDING = 'PENDING', 'Pending Operator Approval'
    APPROVED = 'APPROVED', 'Approved'
    REJECTED = 'REJECTED', 'Rejected'


class TrustTriggerEvent(models.TextChoices):
    AUTHORIZED_ACTION = 'AUTHORIZED_ACTION', 'Authorized Action'
    POLICY_VIOLATION = 'POLICY_VIOLATION', 'Policy Violation'
    SUSPICIOUS_BEHAVIOR = 'SUSPICIOUS_BEHAVIOR', 'Suspicious Behavior'
    REPEATED_DENIAL = 'REPEATED_DENIAL', 'Repeated Denied Request'
    SAFE_DELEGATION = 'SAFE_DELEGATION', 'Safe Delegation'
    UNSAFE_DELEGATION = 'UNSAFE_DELEGATION', 'Unsafe Delegation'
    MANUAL_ADJUSTMENT = 'MANUAL_ADJUSTMENT', 'Manual Adjustment'


def default_risk_weights() -> dict:
    return {
        'PUBLIC_DOC_READ': 1.0,
        'INTERNAL_DOC_READ': 3.0,
        'CONFIDENTIAL_ACCESS': 8.0,
        'EXTERNAL_TRANSMISSION': 12.0,
        'PRIVILEGE_ESCALATION_ATTEMPT': 15.0,
        'DELEGATE_TASK': 2.0,
        'DATA_TRANSFER': 2.5,
        'INTERNAL_FILE_WRITE': 5.0,
        'DATABASE_WRITE': 9.0,
        'RESTRICTED_ACCESS': 11.0,
    }


def default_trust_weights() -> dict:
    return {
        'baseline_trust': 0.80,
        'authorized_bonus_max': 0.15,
        'authorized_saturation': 20,
        'policy_violation_penalty': 0.15,
        'suspicious_behavior_penalty': 0.10,
        'denied_request_penalty': 0.05,
        'repeated_denial_streak_penalty': 0.04,
        'safe_delegation_bonus': 0.015,
        'safe_delegation_cap': 0.05,
        'unsafe_delegation_penalty': 0.12,
    }


class SecurityPolicyConfig(models.Model):
    """Configurable weights, thresholds, and engine toggles for AgentShadow X."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=100, unique=True)
    description = models.TextField(blank=True)
    is_active = models.BooleanField(default=True)

    # Engine feature toggles (useful for baseline vs protected research experiments)
    enable_provenance_checks = models.BooleanField(default=True)
    enable_adaptive_trust = models.BooleanField(default=True)
    enable_risk_budget = models.BooleanField(default=True)

    # Configurable risk weights & modifiers
    risk_weights = models.JSONField(default=default_risk_weights)
    taint_risk_penalty = models.FloatField(default=6.0, validators=[MinValueValidator(0.0)])
    sensitive_external_penalty = models.FloatField(default=5.0, validators=[MinValueValidator(0.0)])
    low_trust_risk_multiplier = models.FloatField(default=0.5, validators=[MinValueValidator(0.0)])

    # Configurable trust scoring weights
    trust_weights = models.JSONField(default=default_trust_weights)

    # Risk-budget thresholds
    default_workflow_risk_budget = models.FloatField(default=25.0, validators=[MinValueValidator(1.0)])
    budget_warning_ratio = models.FloatField(
        default=0.75,
        validators=[MinValueValidator(0.1), MaxValueValidator(1.0)],
    )
    budget_exceeded_action = models.CharField(
        max_length=24,
        choices=AuthorizationOutcome.choices,
        default=AuthorizationOutcome.DENY,
    )

    # Adaptive trust thresholds
    restricted_trust_threshold = models.FloatField(
        default=0.50,
        validators=[MinValueValidator(0.0), MaxValueValidator(1.0)],
    )
    quarantine_trust_threshold = models.FloatField(
        default=0.25,
        validators=[MinValueValidator(0.0), MaxValueValidator(1.0)],
    )
    confidential_min_trust = models.FloatField(
        default=0.65,
        validators=[MinValueValidator(0.0), MaxValueValidator(1.0)],
    )
    external_send_min_trust = models.FloatField(
        default=0.70,
        validators=[MinValueValidator(0.0), MaxValueValidator(1.0)],
    )

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-is_active', 'name']

    def __str__(self):
        return f'{self.name} (active={self.is_active})'


class TrustHistory(models.Model):
    """Explainable audit trail of every deterministic trust score update."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    agent = models.ForeignKey(Agent, on_delete=models.CASCADE, related_name='trust_history')
    workflow_id = models.CharField(max_length=64, blank=True, db_index=True)
    trigger_event = models.CharField(max_length=32, choices=TrustTriggerEvent.choices)
    previous_score = models.FloatField()
    new_score = models.FloatField()
    delta = models.FloatField()
    factor_breakdown = models.JSONField(default=dict)
    weights_snapshot = models.JSONField(default=dict)
    explanation = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return f'{self.agent.name}: {self.previous_score:.3f} -> {self.new_score:.3f} ({self.trigger_event})'


class WorkflowRiskBudget(models.Model):
    """Tracks cumulative workflow risk across all agents and delegations without resetting."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    workflow_id = models.CharField(max_length=64, unique=True, db_index=True)
    root_agent = models.ForeignKey(
        Agent,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='root_risk_budgets',
    )
    policy_config = models.ForeignKey(
        SecurityPolicyConfig,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='workflow_budgets',
    )
    risk_budget = models.FloatField(default=25.0, validators=[MinValueValidator(0.0)])
    cumulative_risk = models.FloatField(default=0.0, validators=[MinValueValidator(0.0)])
    agent_risk_contributions = models.JSONField(default=dict, blank=True)
    budget_exceeded = models.BooleanField(default=False)
    delegation_hops_observed = models.PositiveIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-created_at']

    @property
    def remaining_budget(self) -> float:
        return round(max(0.0, self.risk_budget - self.cumulative_risk), 4)

    @property
    def utilization_ratio(self) -> float:
        if self.risk_budget <= 0:
            return 1.0
        return round(self.cumulative_risk / self.risk_budget, 4)

    def __str__(self):
        return f'{self.workflow_id}: {self.cumulative_risk:.2f}/{self.risk_budget:.2f}'


class ActionRiskRecord(models.Model):
    """Individual action risk calculation within a workflow risk budget."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    budget = models.ForeignKey(
        WorkflowRiskBudget,
        on_delete=models.CASCADE,
        related_name='action_risks',
    )
    agent = models.ForeignKey(Agent, on_delete=models.CASCADE, related_name='action_risk_records')
    action_type = models.CharField(max_length=64)
    base_risk = models.FloatField()
    taint_penalty = models.FloatField(default=0.0)
    sensitivity_penalty = models.FloatField(default=0.0)
    trust_surcharge = models.FloatField(default=0.0)
    total_action_risk = models.FloatField()
    cumulative_risk_after = models.FloatField()
    remaining_budget_after = models.FloatField()
    risk_charged = models.BooleanField(default=True)
    breakdown = models.JSONField(default=dict)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['created_at']


class AuthorizationDecision(models.Model):
    """Output of the central Policy Decision Point (PDP) for a single action request."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    decision_id = models.CharField(max_length=64, unique=True, db_index=True)
    workflow_id = models.CharField(max_length=64, blank=True, db_index=True)
    agent = models.ForeignKey(Agent, on_delete=models.CASCADE, related_name='authorization_decisions')
    target_agent = models.ForeignKey(
        Agent,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='targeted_authorization_decisions',
    )
    resource = models.ForeignKey(
        SyntheticResource,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='authorization_decisions',
    )
    artifact = models.ForeignKey(
        DataArtifact,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='authorization_decisions',
    )
    policy_config = models.ForeignKey(
        SecurityPolicyConfig,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='decisions',
    )

    action_type = models.CharField(max_length=64)
    required_permission = models.CharField(max_length=64, blank=True)
    instruction = models.TextField(blank=True)

    decision = models.CharField(max_length=24, choices=AuthorizationOutcome.choices)
    approval_status = models.CharField(
        max_length=24,
        choices=ApprovalStatus.choices,
        default=ApprovalStatus.NOT_REQUIRED,
    )
    reviewer_notes = models.TextField(blank=True)

    trust_score_at_decision = models.FloatField()
    taint_status_at_decision = models.CharField(max_length=24, default='TRUSTED')
    is_tainted_at_decision = models.BooleanField(default=False)
    resource_sensitivity = models.CharField(max_length=24, default='PUBLIC')

    action_risk = models.FloatField(default=0.0)
    projected_cumulative_risk = models.FloatField(default=0.0)
    remaining_budget_after = models.FloatField(default=0.0)

    triggered_rules = models.JSONField(default=list)
    restrictions_applied = models.JSONField(default=list)
    explanation = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)
    resolved_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return f'{self.decision_id} [{self.decision}] {self.agent.name} -> {self.action_type}'
