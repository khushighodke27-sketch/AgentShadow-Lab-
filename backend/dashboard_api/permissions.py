"""DRF permissions for dashboard telemetry and bootstrap endpoints."""
from rest_framework.permissions import BasePermission, SAFE_METHODS


class DashboardAccessPermission(BasePermission):
    """Read-only dashboard telemetry is open; bootstrap requires operator privileges."""

    def has_permission(self, request, view):
        if request.method in SAFE_METHODS:
            return True
        return request.META.get('HTTP_X_AGENTSHADOW_ROLE', '').upper() != 'VIEWER'
