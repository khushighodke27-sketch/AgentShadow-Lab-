"""URL routes for research experiments."""
from django.urls import include, path
from rest_framework.routers import DefaultRouter

from .views import ExperimentRunViewSet, ExperimentViewSet

router = DefaultRouter()
router.register(r'experiments', ExperimentViewSet, basename='experiment')
router.register(r'runs', ExperimentRunViewSet, basename='experiment-run')

urlpatterns = [
    path('', include(router.urls)),
]
