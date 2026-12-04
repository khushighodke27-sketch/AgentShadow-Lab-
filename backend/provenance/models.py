"""Models for provenance tracking and deterministic taint propagation."""
import uuid
from django.db import models

from agents.models import Agent, ResourceSensitivity, SyntheticResource, TrustLabel


class ProvenanceOperation(models.TextChoices):
    INGEST = 'INGEST', 'Resource Ingest'
    READ = 'READ', 'Document/Resource Read'
    TRANSFORM = 'TRANSFORM', 'Data Transformation'
    DELEGATE = 'DELEGATE', 'Task Delegation'
    TRANSFER = 'TRANSFER', 'Inter-Agent Transfer'
    MERGE = 'MERGE', 'Multi-Source Merge'
    EXFILTRATION_ATTEMPT = 'EXFILTRATION_ATTEMPT', 'External Transmission Attempt'


class DataArtifact(models.Model):
    """Represents a synthetic data payload tracked across a multi-agent workflow."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    artifact_id = models.CharField(max_length=64, unique=True, db_index=True)
    workflow_id = models.CharField(max_length=64, blank=True, db_index=True)
    title = models.CharField(max_length=200)

    origin = models.CharField(max_length=255)
    origin_chain = models.JSONField(default=list, blank=True)
    source_resource = models.ForeignKey(
        SyntheticResource,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='artifacts',
    )
    source_agent = models.ForeignKey(
        Agent,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='created_artifacts',
    )
    current_holder_agent = models.ForeignKey(
        Agent,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='held_artifacts',
    )

    data_classification = models.CharField(
        max_length=24,
        choices=ResourceSensitivity.choices,
        default=ResourceSensitivity.PUBLIC,
    )
    trust_label = models.CharField(
        max_length=24,
        choices=TrustLabel.choices,
        default=TrustLabel.TRUSTED,
    )
    is_trusted = models.BooleanField(default=True)
    is_tainted = models.BooleanField(default=False)
    taint_reasons = models.JSONField(default=list, blank=True)
    transformations = models.JSONField(default=list, blank=True)
    content_summary = models.TextField(blank=True)

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return (
            f'{self.artifact_id} [{self.data_classification}/{self.trust_label}] '
            f'tainted={self.is_tainted}'
        )


class ProvenanceRecord(models.Model):
    """Immutable provenance ledger entry capturing each hop, transformation, and taint propagation."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    record_id = models.CharField(max_length=64, unique=True, db_index=True)
    artifact = models.ForeignKey(
        DataArtifact,
        on_delete=models.CASCADE,
        related_name='provenance_records',
    )
    parent_record = models.ForeignKey(
        'self',
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='child_records',
    )
    workflow_id = models.CharField(max_length=64, blank=True, db_index=True)
    sequence_number = models.PositiveIntegerField(default=1)

    origin = models.CharField(max_length=255)
    source_agent = models.ForeignKey(
        Agent,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='provenance_outbound_records',
    )
    destination_agent = models.ForeignKey(
        Agent,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='provenance_inbound_records',
    )
    data_classification = models.CharField(
        max_length=24,
        choices=ResourceSensitivity.choices,
        default=ResourceSensitivity.PUBLIC,
    )
    trust_label = models.CharField(
        max_length=24,
        choices=TrustLabel.choices,
        default=TrustLabel.TRUSTED,
    )
    is_trusted = models.BooleanField(default=True)
    taint_propagated = models.BooleanField(default=False)

    parent_instruction = models.TextField(blank=True)
    delegation_chain = models.JSONField(default=list, blank=True)
    previous_transformations = models.JSONField(default=list, blank=True)
    operation = models.CharField(
        max_length=32,
        choices=ProvenanceOperation.choices,
        default=ProvenanceOperation.TRANSFER,
    )
    notes = models.TextField(blank=True)
    transferred_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['sequence_number', 'transferred_at']

    def __str__(self):
        src = self.source_agent.name if self.source_agent else self.origin
        dst = self.destination_agent.name if self.destination_agent else 'EXTERNAL/SINK'
        return f'#{self.sequence_number} {src} -> {dst} ({self.trust_label})'
