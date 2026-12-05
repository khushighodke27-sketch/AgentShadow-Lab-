"""URL routes for simulation scenarios and workflow runs."""
from django.urls import include, path
from rest_framework.routers import DefaultRouter

from .views import SimulationScenarioViewSet, WorkflowRunViewSet

router = DefaultRouter()
router.register(r'scenarios', SimulationScenarioViewSet, basename='simulation-scenario')
router.register(r'workflows', WorkflowRunViewSet, basename='workflow-run')

urlpatterns = [
    path('', include(router.urls)),
]
