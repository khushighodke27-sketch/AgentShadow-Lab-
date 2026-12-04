"""DRF views for AgentShadow X dashboard telemetry and system bootstrap."""
from rest_framework import status
from rest_framework.response import Response
from rest_framework.reverse import reverse
from rest_framework.views import APIView

from agents.models import Agent, SyntheticResource
from experiments.services import ExperimentService
from security_engine.services import PolicyConfigService
from simulations.models import SimulationScenario
from simulations.services import SimulationService

from .permissions import DashboardAccessPermission
from .services import DashboardService


class ApiRootView(APIView):
    """Clickable root index of AgentShadow X REST API modules."""

    permission_classes = [DashboardAccessPermission]

    def get(self, request, format=None):
        return Response(
            {
                'service': 'AgentShadow X Security Backend',
                'dashboard_health': reverse('dashboard-health', request=request, format=format),
                'dashboard_overview': reverse('dashboard-overview', request=request, format=format),
                'dashboard_trust_analytics': reverse('dashboard-trust-analytics', request=request, format=format),
                'dashboard_risk_analytics': reverse('dashboard-risk-analytics', request=request, format=format),
                'dashboard_approvals': reverse('dashboard-approvals', request=request, format=format),
                'agents': reverse('agent-list', request=request, format=format),
                'synthetic_resources': reverse('synthetic-resource-list', request=request, format=format),
                'agent_communications': reverse('agent-communication-list', request=request, format=format),
                'provenance_artifacts': reverse('provenance-artifact-list', request=request, format=format),
                'provenance_records': reverse('provenance-record-list', request=request, format=format),
                'security_policies': reverse('security-policy-list', request=request, format=format),
                'trust_history': reverse('trust-history-list', request=request, format=format),
                'risk_budgets': reverse('risk-budget-list', request=request, format=format),
                'authorization_decisions': reverse('authorization-decision-list', request=request, format=format),
                'simulation_scenarios': reverse('simulation-scenario-list', request=request, format=format),
                'workflow_runs': reverse('workflow-run-list', request=request, format=format),
                'audit_logs': reverse('audit-log-list', request=request, format=format),
                'experiments': reverse('experiment-list', request=request, format=format),
                'experiment_runs': reverse('experiment-run-list', request=request, format=format),
            }
        )


class HealthCheckView(APIView):
    """Lightweight health check and subsystem readiness endpoint."""

    permission_classes = [DashboardAccessPermission]

    def get(self, request):
        active_policy = PolicyConfigService.get_active_policy()
        return Response(
            {
                'status': 'ok',
                'service': 'AgentShadow X Security Backend',
                'active_policy': active_policy.name,
                'counts': {
                    'agents': Agent.objects.count(),
                    'resources': SyntheticResource.objects.count(),
                    'scenarios': SimulationScenario.objects.count(),
                },
            }
        )


class DashboardOverviewView(APIView):
    """High-level KPIs, decision distribution, alerts, and audit integrity."""

    permission_classes = [DashboardAccessPermission]

    def get(self, request):
        return Response(DashboardService.get_overview())


class TrustAnalyticsView(APIView):
    """Agent trust leaderboard and recent explainable trust history."""

    permission_classes = [DashboardAccessPermission]

    def get(self, request):
        return Response(DashboardService.get_trust_analytics())


class RiskAnalyticsView(APIView):
    """Workflow risk budgets, remaining headroom, and per-agent risk contributions."""

    permission_classes = [DashboardAccessPermission]

    def get(self, request):
        return Response(DashboardService.get_risk_analytics())


class PendingApprovalsView(APIView):
    """Live queue of REQUIRE_APPROVAL decisions awaiting operator review."""

    permission_classes = [DashboardAccessPermission]

    def get(self, request):
        approvals = DashboardService.get_pending_approvals()
        return Response({'count': len(approvals), 'pending_approvals': approvals})


class ProvenanceGraphView(APIView):
    """Frontend-ready provenance graph (nodes & edges) for a workflow."""

    permission_classes = [DashboardAccessPermission]

    def get(self, request, workflow_id):
        return Response(DashboardService.get_provenance_graph(workflow_id))


class BootstrapSystemView(APIView):
    """Idempotently seed agents, synthetic resources, policies, scenarios, and benchmark experiment."""

    permission_classes = [DashboardAccessPermission]

    def post(self, request):
        scenarios = SimulationService.seed_prebuilt_scenarios()
        experiment = ExperimentService.seed_default_experiment()
        return Response(
            {
                'message': 'AgentShadow X backend bootstrapped successfully.',
                'agents_count': Agent.objects.count(),
                'resources_count': SyntheticResource.objects.count(),
                'scenarios_count': len(scenarios),
                'default_experiment_code': experiment.experiment_code,
            },
            status=status.HTTP_200_OK,
        )

