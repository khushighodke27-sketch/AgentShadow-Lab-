"""URL routes for security engine endpoints."""
from django.urls import include, path
from rest_framework.routers import DefaultRouter

from .views import (
    AuthorizationDecisionViewSet,
    SecurityPolicyConfigViewSet,
    TrustHistoryViewSet,
    WorkflowRiskBudgetViewSet,
)

router = DefaultRouter()
router.register(r'policies', SecurityPolicyConfigViewSet, basename='security-policy')
router.register(r'trust-history', TrustHistoryViewSet, basename='trust-history')
router.register(r'risk-budgets', WorkflowRiskBudgetViewSet, basename='risk-budget')
router.register(r'decisions', AuthorizationDecisionViewSet, basename='authorization-decision')

urlpatterns = [
    path('', include(router.urls)),
]
