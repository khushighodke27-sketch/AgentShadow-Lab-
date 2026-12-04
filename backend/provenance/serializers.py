"""DRF serializers for provenance artifacts and lineage records."""
from rest_framework import serializers

from .models import DataArtifact, ProvenanceOperation, ProvenanceRecord


class ProvenanceRecordSerializer(serializers.ModelSerializer):
    artifact_id_code = serializers.CharField(source='artifact.artifact_id', read_only=True)
    source_agent_name = serializers.CharField(source='source_agent.name', read_only=True, default=None)
    destination_agent_name = serializers.CharField(
        source='destination_agent.name', read_only=True, default='EXTERNAL_SINK'
    )
    parent_record_id_code = serializers.CharField(
        source='parent_record.record_id', read_only=True, default=None
    )

    class Meta:
        model = ProvenanceRecord
        fields = [
            'id',
            'record_id',
            'artifact',
            'artifact_id_code',
            'parent_record',
            'parent_record_id_code',
            'workflow_id',
            'sequence_number',
            'origin',
            'source_agent',
            'source_agent_name',
            'destination_agent',
            'destination_agent_name',
            'data_classification',
            'trust_label',
            'is_trusted',
            'taint_propagated',
            'parent_instruction',
            'delegation_chain',
            'previous_transformations',
            'operation',
            'notes',
            'transferred_at',
        ]
        read_only_fields = ['id', 'record_id', 'transferred_at']


class DataArtifactSerializer(serializers.ModelSerializer):
    source_agent_name = serializers.CharField(source='source_agent.name', read_only=True, default=None)
    current_holder_name = serializers.CharField(
        source='current_holder_agent.name', read_only=True, default=None
    )
    source_resource_code = serializers.CharField(
        source='source_resource.resource_id', read_only=True, default=None
    )
    records_count = serializers.IntegerField(source='provenance_records.count', read_only=True)

    class Meta:
        model = DataArtifact
        fields = [
            'id',
            'artifact_id',
            'workflow_id',
            'title',
            'origin',
            'origin_chain',
            'source_resource',
            'source_resource_code',
            'source_agent',
            'source_agent_name',
            'current_holder_agent',
            'current_holder_name',
            'data_classification',
            'trust_label',
            'is_trusted',
            'is_tainted',
            'taint_reasons',
            'transformations',
            'content_summary',
            'records_count',
            'created_at',
            'updated_at',
        ]
        read_only_fields = ['id', 'artifact_id', 'created_at', 'updated_at']


class IngestResourceSerializer(serializers.Serializer):
    agent_id = serializers.CharField(help_text='Agent UUID or agent_id code')
    resource_id = serializers.CharField(help_text='SyntheticResource UUID or resource_id code')
    workflow_id = serializers.CharField(required=False, allow_blank=True, default='')
    parent_instruction = serializers.CharField(required=False, allow_blank=True, default='')
    operation = serializers.ChoiceField(
        choices=ProvenanceOperation.choices,
        required=False,
        default=ProvenanceOperation.READ,
    )


class PropagateTransferSerializer(serializers.Serializer):
    artifact_id = serializers.CharField(help_text='DataArtifact UUID or artifact_id code')
    source_agent_id = serializers.CharField(help_text='Source Agent UUID or agent_id code')
    destination_agent_id = serializers.CharField(
        required=False,
        allow_null=True,
        allow_blank=True,
        default=None,
        help_text='Destination Agent UUID/agent_id, or null for external sink',
    )
    parent_instruction = serializers.CharField(required=False, allow_blank=True, default='')
    transformation_name = serializers.CharField(required=False, default='TRANSFER')
    operation = serializers.ChoiceField(
        choices=ProvenanceOperation.choices,
        required=False,
        default=ProvenanceOperation.TRANSFER,
    )
    secondary_resource_id = serializers.CharField(required=False, allow_blank=True, default='')
    notes = serializers.CharField(required=False, allow_blank=True, default='')
