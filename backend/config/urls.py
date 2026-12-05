"""Root URL configuration for AgentShadow X backend."""
from django.contrib import admin
from django.urls import include, path

from dashboard_api.views import ApiRootView

urlpatterns = [
    path('', ApiRootView.as_view(), name='project-api-root'),
    path('api/', ApiRootView.as_view(), name='project-api-index'),
    path('admin/', admin.site.urls),
    path('api/agents/', include('agents.urls')),
    path('api/provenance/', include('provenance.urls')),
    path('api/security/', include('security_engine.urls')),
    path('api/simulations/', include('simulations.urls')),
    path('api/audit/', include('audit.urls')),
    path('api/experiments/', include('experiments.urls')),
    path('api/dashboard/', include('dashboard_api.urls')),
]

