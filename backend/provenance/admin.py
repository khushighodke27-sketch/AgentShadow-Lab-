"""Admin registration for provenance app."""
from django.contrib import admin

from .models import DataArtifact, ProvenanceRecord


@admin.register(DataArtifact)
class DataArtifactAdmin(admin.ModelAdmin):
    list_display = (
        'artifact_id',
        'workflow_id',
        'data_classification',
        'trust_label',
        'is_trusted',
        'is_tainted',
        'current_holder_agent',
    )
    list_filter = ('data_classification', 'trust_label', 'is_tainted', 'is_trusted')
    search_fields = ('artifact_id', 'workflow_id', 'origin')


@admin.register(ProvenanceRecord)
class ProvenanceRecordAdmin(admin.ModelAdmin):
    list_display = (
        'record_id',
        'workflow_id',
        'sequence_number',
        'operation',
        'source_agent',
        'destination_agent',
        'trust_label',
        'taint_propagated',
        'transferred_at',
    )
    list_filter = ('operation', 'trust_label', 'taint_propagated')
