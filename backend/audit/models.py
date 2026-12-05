"""Models for tamper-evident security audit logging."""
import uuid
from django.db import models

from agents.models import Agent, SyntheticResource


class AuditEventType(models.TextChoices):
    ACTION_REQUEST = 'ACTION_REQUEST', 'Action Request'
    AUTHORIZATION_DECISION = 'AUTHORIZATION_DECISION', 'Authorization Decision'
    TRUST_UPDATE = 'TRUST_UPDATE', 'Trust Score Update'
    PROVENANCE_TRANSFER = 'PROVENANCE_TRANSFER', 'Provenance Transfer'
    TAINT_DETECTED = 'TAINT_DETECTED', 'Taint Detected'
    BUDGET_WARNING = 'BUDGET_WARNING', 'Risk Budget Warning'
    BUDGET_EXCEEDED = 'BUDGET_EXCEEDED', 'Risk Budget Exceeded'
    PRIVILEGE_ESCALATION = 'PRIVILEGE_ESCALATION', 'Privilege Escalation Attempt'
    APPROVAL_DECISION = 'APPROVAL_DECISION', 'Operator Approval Decision'
    AGENT_STATUS_CHANGE = 'AGENT_STATUS_CHANGE', 'Agent Status Change'
    SIMULATION_EVENT = 'SIMULATION_EVENT', 'Simulation Lifecycle Event'


class AuditSeverity(models.TextChoices):
    INFO = 'INFO', 'Info'
    LOW = 'LOW', 'Low'
    MEDIUM = 'MEDIUM', 'Medium'
    HIGH = 'HIGH', 'High'
    CRITICAL = 'CRITICAL', 'Critical'


class AuditLog(models.Model):
    """Hash-chained security audit event record."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    event_id = models.CharField(max_length=64, unique=True, db_index=True)
    sequence_number = models.PositiveIntegerField(unique=True, db_index=True)
    event_type = models.CharField(max_length=32, choices=AuditEventType.choices)
    severity = models.CharField(max_length=16, choices=AuditSeverity.choices, default=AuditSeverity.INFO)

    workflow_id = models.CharField(max_length=64, blank=True, db_index=True)
    agent = models.ForeignKey(
        Agent,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='audit_logs',
    )
    target_agent = models.ForeignKey(
        Agent,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='targeted_audit_logs',
    )
    resource = models.ForeignKey(
        SyntheticResource,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='audit_logs',
    )
    decision = models.CharField(max_length=32, blank=True)
    summary = models.CharField(max_length=255)
    details = models.JSONField(default=dict, blank=True)

    previous_hash = models.CharField(max_length=64)
    integrity_hash = models.CharField(max_length=64, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-sequence_number']

    def __str__(self):
        return f'#{self.sequence_number} [{self.severity}] {self.event_type}: {self.summary}'
