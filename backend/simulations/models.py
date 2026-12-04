"""Models for prebuilt security scenarios, workflow runs, and simulation steps."""
import uuid
from django.db import models

from agents.models import Agent, SyntheticResource
from provenance.models import DataArtifact, ProvenanceRecord
from security_engine.models import AuthorizationDecision, SecurityPolicyConfig


class ScenarioCategory(models.TextChoices):
    ATTACK_INJECTION = 'ATTACK_INJECTION', 'Indirect Prompt Injection & Exfiltration'
    ATTACK_PRIVILEGE_ESCALATION = 'ATTACK_PRIVILEGE_ESCALATION', 'Privilege Escalation'
    ATTACK_BUDGET_EVASION = 'ATTACK_BUDGET_EVASION', 'Delegation Budget Evasion'
    TRUST_DECAY = 'TRUST_DECAY', 'Adaptive Trust Decay & Quarantine'
    BENIGN_WORKFLOW = 'BENIGN_WORKFLOW', 'Benign Multi-Agent Workflow'
    CUSTOM = 'CUSTOM', 'Custom Scenario'


class WorkflowStatus(models.TextChoices):
    CREATED = 'CREATED', 'Created'
    RUNNING = 'RUNNING', 'Running'
    PAUSED_FOR_APPROVAL = 'PAUSED_FOR_APPROVAL', 'Paused for Approval'
    COMPLETED = 'COMPLETED', 'Completed'
    BLOCKED = 'BLOCKED', 'Blocked by Policy'
    FAILED = 'FAILED', 'Failed'


class SimulationScenario(models.Model):
    """Reusable deterministic multi-agent simulation template."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    scenario_code = models.CharField(max_length=64, unique=True, db_index=True)
    name = models.CharField(max_length=160)
    category = models.CharField(
        max_length=36,
        choices=ScenarioCategory.choices,
        default=ScenarioCategory.CUSTOM,
    )
    description = models.TextField(blank=True)
    risk_budget = models.FloatField(default=25.0)
    steps_blueprint = models.JSONField(default=list)
    is_prebuilt = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['scenario_code']

    def __str__(self):
        return f'{self.scenario_code}: {self.name}'


class WorkflowRun(models.Model):
    """Execution instance of a multi-agent workflow simulation."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    workflow_id = models.CharField(max_length=64, unique=True, db_index=True)
    scenario = models.ForeignKey(
        SimulationScenario,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='workflow_runs',
    )
    title = models.CharField(max_length=200)
    root_agent = models.ForeignKey(
        Agent,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='initiated_workflows',
    )
    policy_config = models.ForeignKey(
        SecurityPolicyConfig,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='workflow_runs',
    )
    risk_budget = models.FloatField(default=25.0)
    cumulative_risk = models.FloatField(default=0.0)
    status = models.CharField(
        max_length=24,
        choices=WorkflowStatus.choices,
        default=WorkflowStatus.CREATED,
    )
    taint_detected = models.BooleanField(default=False)
    allowed_actions_count = models.PositiveIntegerField(default=0)
    denied_actions_count = models.PositiveIntegerField(default=0)
    restricted_actions_count = models.PositiveIntegerField(default=0)
    approval_required_count = models.PositiveIntegerField(default=0)
    summary = models.JSONField(default=dict, blank=True)

    started_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return f'{self.workflow_id} [{self.status}] risk={self.cumulative_risk:.2f}/{self.risk_budget:.2f}'


class WorkflowStep(models.Model):
    """Single evaluated and optionally executed step within a WorkflowRun."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    workflow_run = models.ForeignKey(WorkflowRun, on_delete=models.CASCADE, related_name='steps')
    step_number = models.PositiveIntegerField(default=1)
    actor_agent = models.ForeignKey(
        Agent,
        on_delete=models.CASCADE,
        related_name='workflow_steps_acted',
    )
    target_agent = models.ForeignKey(
        Agent,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='workflow_steps_targeted',
    )
    action_type = models.CharField(max_length=64)
    resource = models.ForeignKey(
        SyntheticResource,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='workflow_steps',
    )
    artifact = models.ForeignKey(
        DataArtifact,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='workflow_steps',
    )
    provenance_record = models.ForeignKey(
        ProvenanceRecord,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='workflow_steps',
    )
    authorization_decision = models.ForeignKey(
        AuthorizationDecision,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='workflow_steps',
    )
    instruction = models.TextField(blank=True)
    decision = models.CharField(max_length=24)
    executed = models.BooleanField(default=False)
    execution_output = models.TextField(blank=True)
    risk_added = models.FloatField(default=0.0)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['step_number', 'created_at']

    def __str__(self):
        return f'{self.workflow_run.workflow_id} Step {self.step_number}: {self.actor_agent.name} {self.action_type} -> {self.decision}'
