"""Admin registration for audit app."""
from django.contrib import admin

from .models import AuditLog


@admin.register(AuditLog)
class AuditLogAdmin(admin.ModelAdmin):
    list_display = ('sequence_number', 'event_id', 'event_type', 'severity', 'workflow_id', 'agent', 'decision', 'created_at')
    list_filter = ('severity', 'event_type', 'decision')
    search_fields = ('event_id', 'workflow_id', 'summary')
    readonly_fields = ('previous_hash', 'integrity_hash', 'sequence_number', 'event_id')
