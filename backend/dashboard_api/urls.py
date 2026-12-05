"""URL routes for Member 2 dashboard and telemetry APIs."""
from django.urls import path

from .views import (
    BootstrapSystemView,
    DashboardOverviewView,
    HealthCheckView,
    PendingApprovalsView,
    ProvenanceGraphView,
    RiskAnalyticsView,
    TrustAnalyticsView,
)

urlpatterns = [
    path('health/', HealthCheckView.as_view(), name='dashboard-health'),
    path('bootstrap/', BootstrapSystemView.as_view(), name='dashboard-bootstrap'),
    path('overview/', DashboardOverviewView.as_view(), name='dashboard-overview'),
    path('trust-analytics/', TrustAnalyticsView.as_view(), name='dashboard-trust-analytics'),
    path('risk-analytics/', RiskAnalyticsView.as_view(), name='dashboard-risk-analytics'),
    path('approvals/', PendingApprovalsView.as_view(), name='dashboard-approvals'),
    path(
        'provenance-graph/<str:workflow_id>/',
        ProvenanceGraphView.as_view(),
        name='dashboard-provenance-graph',
    ),
]
