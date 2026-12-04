"""Models for reproducible comparative cybersecurity experiments."""
import uuid
from django.db import models

from security_engine.models import SecurityPolicyConfig


class Experiment(models.Model):
    """Defines a comparative evaluation comparing Baseline RBAC vs AgentShadow X."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    experiment_code = models.CharField(max_length=64, unique=True, db_index=True)
    name = models.CharField(max_length=180)
    hypothesis = models.TextField(blank=True)
    scenario_codes = models.JSONField(default=list)
    baseline_policy = models.ForeignKey(
        SecurityPolicyConfig,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='baseline_experiments',
    )
    protected_policy = models.ForeignKey(
        SecurityPolicyConfig,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='protected_experiments',
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return f'{self.experiment_code}: {self.name}'


class ExperimentRun(models.Model):
    """Stores quantitative evaluation metrics from executing an Experiment."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    experiment = models.ForeignKey(Experiment, on_delete=models.CASCADE, related_name='runs')
    run_code = models.CharField(max_length=64, unique=True, db_index=True)
    status = models.CharField(max_length=24, default='COMPLETED')
    baseline_metrics = models.JSONField(default=dict)
    protected_metrics = models.JSONField(default=dict)
    comparative_summary = models.JSONField(default=dict)
    per_scenario_results = models.JSONField(default=list)
    executed_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-executed_at']

    def __str__(self):
        return f'{self.run_code} ({self.experiment.experiment_code})'
