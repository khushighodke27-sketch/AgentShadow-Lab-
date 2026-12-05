"""DRF serializers for experiments and comparative evaluation runs."""
from rest_framework import serializers

from .models import Experiment, ExperimentRun


class ExperimentRunSerializer(serializers.ModelSerializer):
    experiment_code = serializers.CharField(source='experiment.experiment_code', read_only=True)

    class Meta:
        model = ExperimentRun
        fields = [
            'id',
            'experiment',
            'experiment_code',
            'run_code',
            'status',
            'baseline_metrics',
            'protected_metrics',
            'comparative_summary',
            'per_scenario_results',
            'executed_at',
        ]
        read_only_fields = ['id', 'run_code', 'executed_at']


class ExperimentSerializer(serializers.ModelSerializer):
    baseline_policy_name = serializers.CharField(source='baseline_policy.name', read_only=True, default=None)
    protected_policy_name = serializers.CharField(source='protected_policy.name', read_only=True, default=None)
    latest_run = serializers.SerializerMethodField()

    class Meta:
        model = Experiment
        fields = [
            'id',
            'experiment_code',
            'name',
            'hypothesis',
            'scenario_codes',
            'baseline_policy',
            'baseline_policy_name',
            'protected_policy',
            'protected_policy_name',
            'latest_run',
            'created_at',
            'updated_at',
        ]
        read_only_fields = ['id', 'created_at', 'updated_at']

    def get_latest_run(self, obj: Experiment):
        latest = obj.runs.order_by('-executed_at').first()
        return ExperimentRunSerializer(latest).data if latest else None
