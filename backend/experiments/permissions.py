"""DRF permissions for research experiments."""
from rest_framework.permissions import BasePermission, SAFE_METHODS


class ExperimentOperatorPermission(BasePermission):
    """Allow read inspection for all; prevent VIEWER role from creating or executing experiments."""

    def has_permission(self, request, view):
        if request.method in SAFE_METHODS:
            return True
        return request.META.get('HTTP_X_AGENTSHADOW_ROLE', '').upper() != 'VIEWER'
