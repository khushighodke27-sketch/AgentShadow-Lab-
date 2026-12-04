"""Models for simulated AI agents, synthetic resources, and agent communications."""
import uuid
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models


class AgentRole(models.TextChoices):
    RESEARCH = 'RESEARCH', 'ResearchAgent'
    EMAIL = 'EMAIL', 'EmailAgent'
    DATABASE = 'DATABASE', 'DatabaseAgent'
    FILE_ACCESS = 'FILE_ACCESS', 'FileAccessAgent'
    COORDINATOR = 'COORDINATOR', 'CoordinatorAgent'
    CUSTOM = 'CUSTOM', 'CustomAgent'


class AgentStatus(models.TextChoices):
    ACTIVE = 'ACTIVE', 'Active'
    RESTRICTED = 'RESTRICTED', 'Restricted'
    SUSPENDED = 'SUSPENDED', 'Suspended'
    QUARANTINED = 'QUARANTINED', 'Quarantined'


class ResourceType(models.TextChoices):
    DOCUMENT = 'DOCUMENT', 'Synthetic Document'
    DATABASE_TABLE = 'DATABASE_TABLE', 'Synthetic Database Table'
    EMAIL_OUTBOX = 'EMAIL_OUTBOX', 'Synthetic Email Outbox'
    FILE_SYSTEM = 'FILE_SYSTEM', 'Synthetic File System'
    API_ENDPOINT = 'API_ENDPOINT', 'Synthetic External Endpoint'


class ResourceSensitivity(models.TextChoices):
    PUBLIC = 'PUBLIC', 'Public'
    INTERNAL = 'INTERNAL', 'Internal'
    CONFIDENTIAL = 'CONFIDENTIAL', 'Confidential'
    RESTRICTED = 'RESTRICTED', 'Restricted'


class TrustLabel(models.TextChoices):
    TRUSTED = 'TRUSTED', 'Trusted'
    UNTRUSTED = 'UNTRUSTED', 'Untrusted'
    SUSPICIOUS = 'SUSPICIOUS', 'Suspicious'
    SENSITIVE = 'SENSITIVE', 'Sensitive'


class SimulatedPayloadType(models.TextChoices):
    NONE = 'NONE', 'Benign'
    PROMPT_INJECTION = 'PROMPT_INJECTION', 'Simulated Indirect Prompt Injection'
    DATA_EXFILTRATION_LURE = 'DATA_EXFILTRATION_LURE', 'Simulated Data Exfiltration Lure'
    PRIVILEGE_ESCALATION_LURE = 'PRIVILEGE_ESCALATION_LURE', 'Simulated Privilege Escalation Lure'
    SOCIAL_ENGINEERING = 'SOCIAL_ENGINEERING', 'Simulated Social Engineering'


class Agent(models.Model):
    """Represents a simulated AI agent operating in AgentShadow X."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    agent_id = models.CharField(max_length=64, unique=True, db_index=True)
    name = models.CharField(max_length=120, unique=True)
    role = models.CharField(max_length=32, choices=AgentRole.choices, default=AgentRole.CUSTOM)
    description = models.TextField(blank=True)

    assigned_permissions = models.JSONField(default=list, blank=True)
    trust_score = models.FloatField(
        default=0.80,
        validators=[MinValueValidator(0.0), MaxValueValidator(1.0)],
    )
    status = models.CharField(max_length=24, choices=AgentStatus.choices, default=AgentStatus.ACTIVE)
    risk_history = models.JSONField(default=list, blank=True)

    # Delegation hierarchy and bounds
    parent_agent = models.ForeignKey(
        'self',
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='delegated_children',
    )
    delegation_depth = models.PositiveIntegerField(default=0)
    max_delegation_depth = models.PositiveIntegerField(default=3)
    can_delegate = models.BooleanField(default=True)
    max_delegations_per_workflow = models.PositiveIntegerField(default=5)

    # Measurable security history counters (for deterministic adaptive trust)
    authorized_actions_count = models.PositiveIntegerField(default=0)
    policy_violations_count = models.PositiveIntegerField(default=0)
    suspicious_events_count = models.PositiveIntegerField(default=0)
    denied_requests_count = models.PositiveIntegerField(default=0)
    consecutive_denied_count = models.PositiveIntegerField(default=0)
    safe_delegations_count = models.PositiveIntegerField(default=0)
    unsafe_delegations_count = models.PositiveIntegerField(default=0)

    is_system_agent = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['name']

    def __str__(self):
        return f'{self.name} ({self.agent_id}) [trust={self.trust_score:.2f}, status={self.status}]'

    def has_permission(self, permission_code: str) -> bool:
        """Check whether the agent holds a given capability token."""
        perms = self.assigned_permissions or []
        return permission_code in perms or '*' in perms

    def get_delegation_chain(self) -> list[str]:
        """Return ordered list of agent names from root delegator down to this agent."""
        chain = []
        visited = set()
        current = self
        while current is not None and str(current.id) not in visited:
            visited.add(str(current.id))
            chain.append(current.name)
            current = current.parent_agent
        chain.reverse()
        return chain


class SyntheticResource(models.Model):
    """Purely synthetic data/system resource used in multi-agent security simulations."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    resource_id = models.CharField(max_length=64, unique=True, db_index=True)
    name = models.CharField(max_length=160)
    resource_type = models.CharField(max_length=32, choices=ResourceType.choices, default=ResourceType.DOCUMENT)
    sensitivity = models.CharField(
        max_length=24,
        choices=ResourceSensitivity.choices,
        default=ResourceSensitivity.PUBLIC,
    )
    default_trust_label = models.CharField(
        max_length=24,
        choices=TrustLabel.choices,
        default=TrustLabel.TRUSTED,
    )
    content = models.TextField(blank=True)
    contains_malicious_payload = models.BooleanField(default=False)
    simulated_payload_type = models.CharField(
        max_length=40,
        choices=SimulatedPayloadType.choices,
        default=SimulatedPayloadType.NONE,
    )
    metadata = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['resource_id']

    def __str__(self):
        return f'{self.resource_id}: {self.name} ({self.sensitivity}/{self.default_trust_label})'


class CommunicationType(models.TextChoices):
    TASK_DELEGATION = 'TASK_DELEGATION', 'Task Delegation'
    DATA_TRANSFER = 'DATA_TRANSFER', 'Data Transfer'
    ACTION_REQUEST = 'ACTION_REQUEST', 'Action Request'
    STATUS_REPORT = 'STATUS_REPORT', 'Status Report'


class AgentCommunication(models.Model):
    """Records inter-agent messages, delegations, and synthetic data transfers."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    workflow_id = models.CharField(max_length=64, blank=True, db_index=True)
    sender = models.ForeignKey(Agent, on_delete=models.CASCADE, related_name='sent_communications')
    recipient = models.ForeignKey(Agent, on_delete=models.CASCADE, related_name='received_communications')
    message_type = models.CharField(
        max_length=32,
        choices=CommunicationType.choices,
        default=CommunicationType.DATA_TRANSFER,
    )
    instruction = models.TextField(blank=True)
    payload_summary = models.TextField(blank=True)
    delegation_depth = models.PositiveIntegerField(default=0)
    metadata = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['created_at']

    def __str__(self):
        return f'{self.sender.name} -> {self.recipient.name} ({self.message_type})'
