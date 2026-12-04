"""Root URL configuration for AgentShadow X backend."""
from django.contrib import admin
from django.urls import include, path

urlpatterns = [
    path('admin/', admin.site.urls),
    path('api/agents/', include('agents.urls')),
    path('api/provenance/', include('provenance.urls')),
    path('api/security/', include('security_engine.urls')),
    path('api/simulations/', include('simulations.urls')),
    path('api/audit/', include('audit.urls')),
    path('api/experiments/', include('experiments.urls')),
    path('api/dashboard/', include('dashboard_api.urls')),
]
