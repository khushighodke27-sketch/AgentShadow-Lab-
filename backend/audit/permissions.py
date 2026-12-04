"""DRF permission classes for audit logs (append-only / read-only over REST)."""
from rest_framework.permissions import BasePermission, SAFE_METHODS


class AuditReadOnlyOrAppendPermission(BasePermission):
    """Audit logs cannot be modified or deleted through the API."""

    def has_permission(self, request, view):
        if request.method in SAFE_METHODS:
            return True
        if request.method == 'POST':
            return request.META.get('HTTP_X_AGENTSHADOW_ROLE', '').upper() != 'VIEWER'
        return False
