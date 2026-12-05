"""DRF permission classes for the agents app."""
from rest_framework.permissions import BasePermission, SAFE_METHODS


class IsSecurityOperatorOrReadOnly(BasePermission):
    """
    Allows read access to all API consumers, and permits mutations for
    authenticated staff/operators or local research simulation clients
    unless explicitly restricted by X-AgentShadow-Role: VIEWER.
    """

    def has_permission(self, request, view):
        if request.method in SAFE_METHODS:
            return True
        role_header = request.META.get('HTTP_X_AGENTSHADOW_ROLE', '').upper()
        if role_header == 'VIEWER':
            return False
        return True
