"""DRF permissions for provenance endpoints."""
from rest_framework.permissions import BasePermission, SAFE_METHODS


class ProvenanceAccessPermission(BasePermission):
    """Allow read inspection for all; mutations allowed for non-viewer operators."""

    def has_permission(self, request, view):
        if request.method in SAFE_METHODS:
            return True
        return request.META.get('HTTP_X_AGENTSHADOW_ROLE', '').upper() != 'VIEWER'
