"""DRF views for seeding and running comparative research experiments."""
from rest_framework import status, viewsets
from rest_framework.decorators import action
from rest_framework.response import Response

from .models import Experiment, ExperimentRun
from .permissions import ExperimentOperatorPermission
from .serializers import ExperimentRunSerializer, ExperimentSerializer
from .services import ExperimentService


class ExperimentViewSet(viewsets.ModelViewSet):
    """Manage comparative experiments and execute Baseline vs AgentShadow X benchmarks."""

    queryset = Experiment.objects.select_related('baseline_policy', 'protected_policy').all()
    serializer_class = ExperimentSerializer
    permission_classes = [ExperimentOperatorPermission]

    @action(detail=False, methods=['post'])
    def seed(self, request):
        """Seed the default comparative benchmark experiment and policies."""
        exp = ExperimentService.seed_default_experiment()
        return Response(ExperimentSerializer(exp).data, status=status.HTTP_200_OK)

    @action(detail=True, methods=['post'])
    def run(self, request, pk=None):
        """Execute this experiment and return comparative metrics."""
        experiment = self.get_object()
        exp_run = ExperimentService.run_experiment(experiment)
        return Response(ExperimentRunSerializer(exp_run).data, status=status.HTTP_201_CREATED)


class ExperimentRunViewSet(viewsets.ReadOnlyModelViewSet):
    """Inspect historical experiment run results and metrics."""

    queryset = ExperimentRun.objects.select_related('experiment').all()
    serializer_class = ExperimentRunSerializer
    permission_classes = [ExperimentOperatorPermission]
