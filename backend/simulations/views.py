"""DRF views for scenario management and deterministic workflow simulation runs."""
from django.shortcuts import get_object_or_404
from rest_framework import status, viewsets
from rest_framework.decorators import action
from rest_framework.response import Response

from security_engine.models import SecurityPolicyConfig

from .models import SimulationScenario, WorkflowRun
from .permissions import SimulationOperatorPermission
from .serializers import (
    RunCustomWorkflowSerializer,
    RunScenarioRequestSerializer,
    SimulationScenarioSerializer,
    StepBlueprintItemSerializer,
    WorkflowRunSerializer,
    WorkflowStepSerializer,
)
from .services import SimulationService


class SimulationScenarioViewSet(viewsets.ModelViewSet):
    """Manage prebuilt and custom simulation scenarios."""

    queryset = SimulationScenario.objects.all()
    serializer_class = SimulationScenarioSerializer
    permission_classes = [SimulationOperatorPermission]

    @action(detail=False, methods=['post'])
    def seed(self, request):
        """Seed all prebuilt academic cybersecurity simulation scenarios."""
        reset = bool(request.data.get('reset', False))
        scenarios = SimulationService.seed_prebuilt_scenarios(reset_existing=reset)
        return Response(
            {
                'message': 'Prebuilt simulation scenarios seeded.',
                'count': len(scenarios),
                'scenarios': SimulationScenarioSerializer(scenarios, many=True).data,
            },
            status=status.HTTP_200_OK,
        )

    @action(detail=True, methods=['post'])
    def run(self, request, pk=None):
        """Execute this scenario through the full AgentShadow X security pipeline."""
        scenario = self.get_object()
        serializer = RunScenarioRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data

        policy = (
            get_object_or_404(SecurityPolicyConfig, id=data['policy_id'])
            if data.get('policy_id')
            else None
        )
        run = SimulationService.run_simulation(
            scenario=scenario,
            risk_budget=data.get('risk_budget'),
            policy=policy,
            reset_agents_before_run=data['reset_agents_before_run'],
        )
        return Response(WorkflowRunSerializer(run).data, status=status.HTTP_201_CREATED)


class WorkflowRunViewSet(viewsets.ReadOnlyModelViewSet):
    """Inspect executed workflow simulations or run custom step-by-step workflows."""

    queryset = WorkflowRun.objects.select_related(
        'scenario', 'root_agent', 'policy_config'
    ).prefetch_related('steps__actor_agent', 'steps__target_agent', 'steps__resource').all()
    serializer_class = WorkflowRunSerializer
    permission_classes = [SimulationOperatorPermission]

    def get_queryset(self):
        queryset = super().get_queryset()
        wf_status = self.request.query_params.get('status')
        taint_detected = self.request.query_params.get('taint_detected')
        if wf_status:
            queryset = queryset.filter(status=wf_status)
        if taint_detected is not None:
            queryset = queryset.filter(taint_detected=taint_detected.lower() in ('1', 'true', 'yes'))
        return queryset

    @action(detail=False, methods=['post'], url_path='run-custom')
    def run_custom(self, request):
        """Execute a custom multi-step multi-agent workflow."""
        serializer = RunCustomWorkflowSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data

        policy = (
            get_object_or_404(SecurityPolicyConfig, id=data['policy_id'])
            if data.get('policy_id')
            else None
        )
        run = SimulationService.run_simulation(
            custom_steps=data['steps'],
            title=data['title'],
            risk_budget=data.get('risk_budget'),
            policy=policy,
            reset_agents_before_run=data['reset_agents_before_run'],
        )
        return Response(WorkflowRunSerializer(run).data, status=status.HTTP_201_CREATED)

    @action(detail=True, methods=['post'])
    def step(self, request, pk=None):
        """Append and execute one interactive step on an existing WorkflowRun."""
        workflow_run = self.get_object()
        serializer = StepBlueprintItemSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        step_def = serializer.validated_data

        last_step = workflow_run.steps.order_by('-step_number').first()
        next_num = (last_step.step_number + 1) if last_step else 1
        last_artifact = last_step.artifact if last_step else None

        step_obj, _ = SimulationService.execute_step(
            workflow_run=workflow_run,
            step_def=step_def,
            step_number=step_def.get('step_number') or next_num,
            active_artifact=last_artifact,
        )
        workflow_run.refresh_from_db()
        return Response(
            {
                'step': WorkflowStepSerializer(step_obj).data,
                'workflow': WorkflowRunSerializer(workflow_run).data,
            },
            status=status.HTTP_201_CREATED,
        )
