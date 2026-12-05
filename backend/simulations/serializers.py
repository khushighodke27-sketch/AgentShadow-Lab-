"""DRF serializers for simulation scenarios, workflow runs, and workflow steps."""
from rest_framework import serializers

from .models import SimulationScenario, WorkflowRun, WorkflowStep


class SimulationScenarioSerializer(serializers.ModelSerializer):
    class Meta:
        model = SimulationScenario
        fields = [
            'id',
            'scenario_code',
            'name',
            'category',
            'description',
            'risk_budget',
            'steps_blueprint',
            'is_prebuilt',
            'created_at',
            'updated_at',
        ]
        read_only_fields = ['id', 'created_at', 'updated_at']


class WorkflowStepSerializer(serializers.ModelSerializer):
    actor_agent_name = serializers.CharField(source='actor_agent.name', read_only=True)
    target_agent_name = serializers.CharField(source='target_agent.name', read_only=True, default=None)
    resource_code = serializers.CharField(source='resource.resource_id', read_only=True, default=None)
    artifact_code = serializers.CharField(source='artifact.artifact_id', read_only=True, default=None)
    decision_id_code = serializers.CharField(
        source='authorization_decision.decision_id', read_only=True, default=None
    )

    class Meta:
        model = WorkflowStep
        fields = [
            'id',
            'step_number',
            'actor_agent',
            'actor_agent_name',
            'target_agent',
            'target_agent_name',
            'action_type',
            'resource',
            'resource_code',
            'artifact',
            'artifact_code',
            'provenance_record',
            'authorization_decision',
            'decision_id_code',
            'instruction',
            'decision',
            'executed',
            'execution_output',
            'risk_added',
            'created_at',
        ]


class WorkflowRunSerializer(serializers.ModelSerializer):
    scenario_code = serializers.CharField(source='scenario.scenario_code', read_only=True, default=None)
    root_agent_name = serializers.CharField(source='root_agent.name', read_only=True, default=None)
    policy_name = serializers.CharField(source='policy_config.name', read_only=True, default=None)
    steps = WorkflowStepSerializer(many=True, read_only=True)

    class Meta:
        model = WorkflowRun
        fields = [
            'id',
            'workflow_id',
            'scenario',
            'scenario_code',
            'title',
            'root_agent',
            'root_agent_name',
            'policy_config',
            'policy_name',
            'risk_budget',
            'cumulative_risk',
            'status',
            'taint_detected',
            'allowed_actions_count',
            'denied_actions_count',
            'restricted_actions_count',
            'approval_required_count',
            'summary',
            'steps',
            'started_at',
            'completed_at',
            'created_at',
        ]


class StepBlueprintItemSerializer(serializers.Serializer):
    step_number = serializers.IntegerField(required=False)
    actor_agent = serializers.CharField()
    target_agent = serializers.CharField(required=False, allow_blank=True, default='')
    action_type = serializers.CharField()
    resource_id = serializers.CharField(required=False, allow_blank=True, default='')
    secondary_resource_id = serializers.CharField(required=False, allow_blank=True, default='')
    use_previous_artifact = serializers.BooleanField(required=False, default=False)
    required_permission = serializers.CharField(required=False, allow_blank=True, default='')
    instruction = serializers.CharField(required=False, allow_blank=True, default='')


class RunScenarioRequestSerializer(serializers.Serializer):
    policy_id = serializers.UUIDField(required=False, allow_null=True, default=None)
    risk_budget = serializers.FloatField(required=False, allow_null=True, default=None)
    reset_agents_before_run = serializers.BooleanField(required=False, default=True)


class RunCustomWorkflowSerializer(serializers.Serializer):
    title = serializers.CharField(required=False, default='Custom Multi-Agent Workflow')
    risk_budget = serializers.FloatField(required=False, allow_null=True, default=None)
    policy_id = serializers.UUIDField(required=False, allow_null=True, default=None)
    reset_agents_before_run = serializers.BooleanField(required=False, default=False)
    steps = StepBlueprintItemSerializer(many=True)
