"""URL routes for the agents application."""
from django.urls import include, path
from rest_framework.routers import DefaultRouter

from .views import AgentCommunicationViewSet, AgentViewSet, SyntheticResourceViewSet

router = DefaultRouter()
router.register(r'agents', AgentViewSet, basename='agent')
router.register(r'resources', SyntheticResourceViewSet, basename='synthetic-resource')
router.register(r'communications', AgentCommunicationViewSet, basename='agent-communication')

urlpatterns = [
    path('', include(router.urls)),
]
