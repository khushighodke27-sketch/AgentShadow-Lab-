"""Lightweight CORS middleware for local frontend/research dashboard integration."""
from django.conf import settings
from django.http import HttpResponse


class SimpleCORSMiddleware:
    """Attach permissive or origin-filtered CORS headers for API responses."""

    ALLOWED_METHODS = 'GET, POST, PUT, PATCH, DELETE, OPTIONS'
    ALLOWED_HEADERS = 'Authorization, Content-Type, X-Requested-With, X-AgentShadow-Role'

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.method == 'OPTIONS':
            response = HttpResponse(status=204)
        else:
            response = self.get_response(request)

        origin = request.META.get('HTTP_ORIGIN')
        allow_all = getattr(settings, 'CORS_ALLOW_ALL_ORIGINS', False)
        allowed_origins = getattr(settings, 'CORS_ALLOWED_ORIGINS', [])

        if allow_all:
            response['Access-Control-Allow-Origin'] = origin or '*'
        elif origin and origin in allowed_origins:
            response['Access-Control-Allow-Origin'] = origin

        response['Access-Control-Allow-Methods'] = self.ALLOWED_METHODS
        response['Access-Control-Allow-Headers'] = self.ALLOWED_HEADERS
        response['Access-Control-Allow-Credentials'] = 'true'
        return response
