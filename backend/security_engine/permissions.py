"""DRF permission classes for security engine policy configuration and approvals."""
from rest_framework.permissions import BasePermission, SAFE_METHODS


class SecurityAdminOrReadOnly(BasePermission):
    """
    Allows read access to telemetry and decisions; restricts policy edits and
    approval resolution from VIEWER role headers.
    """

    def has_permission(self, request, view):
        if request.method in SAFE_METHODS:
            return True
        role_header = request.META.get('HTTP_X_AGENTSHADOW_ROLE', '').upper()
        if role_header == 'VIEWER':
            return False
        return True
