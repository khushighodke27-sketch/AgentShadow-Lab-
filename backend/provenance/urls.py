"""URL routes for provenance tracking APIs."""
from django.urls import include, path
from rest_framework.routers import DefaultRouter

from .views import (
    DataArtifactViewSet,
    IngestProvenanceView,
    PropagateTransferView,
    ProvenanceRecordViewSet,
    WorkflowProvenanceChainView,
)

router = DefaultRouter()
router.register(r'artifacts', DataArtifactViewSet, basename='provenance-artifact')
router.register(r'records', ProvenanceRecordViewSet, basename='provenance-record')

urlpatterns = [
    path('ingest/', IngestProvenanceView.as_view(), name='provenance-ingest'),
    path('transfer/', PropagateTransferView.as_view(), name='provenance-transfer'),
    path(
        'workflows/<str:workflow_id>/chain/',
        WorkflowProvenanceChainView.as_view(),
        name='provenance-workflow-chain',
    ),
    path('', include(router.urls)),
]
