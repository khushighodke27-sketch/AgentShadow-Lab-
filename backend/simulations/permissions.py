"""DRF permissions for simulations endpoints."""
from rest_framework.permissions import BasePermission, SAFE_METHODS


class SimulationOperatorPermission(BasePermission):
    """Allow read access for all; prevent VIEWER role from triggering or modifying simulations."""

    def has_permission(self, request, view):
        if request.method in SAFE_METHODS:
            return True
        return request.META.get('HTTP_X_AGENTSHADOW_ROLE', '').upper() != 'VIEWER'
