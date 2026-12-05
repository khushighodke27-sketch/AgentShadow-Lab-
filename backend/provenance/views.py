"""DRF views for provenance inspection, ingestion, and taint propagation."""
from rest_framework import status, viewsets
from rest_framework.decorators import action
from rest_framework.response import Response
from rest_framework.views import APIView

from agents.models import Agent, SyntheticResource
from config.utils import resolve_object_by_identifier

from .models import DataArtifact, ProvenanceRecord
from .permissions import ProvenanceAccessPermission
from .serializers import (
    DataArtifactSerializer,
    IngestResourceSerializer,
    PropagateTransferSerializer,
    ProvenanceRecordSerializer,
)
from .services import ProvenanceService


def _resolve_agent(identifier: str) -> Agent:
    return resolve_object_by_identifier(Agent, identifier, ('agent_id', 'name'))


def _resolve_resource(identifier: str) -> SyntheticResource:
    return resolve_object_by_identifier(SyntheticResource, identifier, ('resource_id',))


def _resolve_artifact(identifier: str) -> DataArtifact:
    return resolve_object_by_identifier(DataArtifact, identifier, ('artifact_id',))


class DataArtifactViewSet(viewsets.ReadOnlyModelViewSet):
    """Inspect tracked data artifacts and their complete provenance chains."""

    queryset = DataArtifact.objects.select_related(
        'source_resource', 'source_agent', 'current_holder_agent'
    ).all()
    serializer_class = DataArtifactSerializer
    permission_classes = [ProvenanceAccessPermission]

    def get_queryset(self):
        queryset = super().get_queryset()
        workflow_id = self.request.query_params.get('workflow_id')
        trust_label = self.request.query_params.get('trust_label')
        is_tainted = self.request.query_params.get('is_tainted')
        if workflow_id:
            queryset = queryset.filter(workflow_id=workflow_id)
        if trust_label:
            queryset = queryset.filter(trust_label=trust_label)
        if is_tainted is not None:
            queryset = queryset.filter(is_tainted=is_tainted.lower() in ('1', 'true', 'yes'))
        return queryset

    @action(detail=True, methods=['get'])
    def chain(self, request, pk=None):
        """Return the complete provenance chain and DAG edges for this artifact."""
        artifact = self.get_object()
        return Response(ProvenanceService.build_artifact_chain(artifact))


class ProvenanceRecordViewSet(viewsets.ReadOnlyModelViewSet):
    """Inspect individual provenance transfer and transformation events."""

    queryset = ProvenanceRecord.objects.select_related(
        'artifact', 'parent_record', 'source_agent', 'destination_agent'
    ).all()
    serializer_class = ProvenanceRecordSerializer
    permission_classes = [ProvenanceAccessPermission]

    def get_queryset(self):
        queryset = super().get_queryset()
        workflow_id = self.request.query_params.get('workflow_id')
        trust_label = self.request.query_params.get('trust_label')
        taint_propagated = self.request.query_params.get('taint_propagated')
        if workflow_id:
            queryset = queryset.filter(workflow_id=workflow_id)
        if trust_label:
            queryset = queryset.filter(trust_label=trust_label)
        if taint_propagated is not None:
            queryset = queryset.filter(
                taint_propagated=taint_propagated.lower() in ('1', 'true', 'yes')
            )
        return queryset


class IngestProvenanceView(APIView):
    """Ingest a synthetic resource into provenance tracking on behalf of an agent."""

    permission_classes = [ProvenanceAccessPermission]

    def post(self, request):
        serializer = IngestResourceSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data

        agent = _resolve_agent(data['agent_id'])
        resource = _resolve_resource(data['resource_id'])

        artifact, record = ProvenanceService.ingest_resource(
            agent=agent,
            resource=resource,
            workflow_id=data.get('workflow_id', ''),
            parent_instruction=data.get('parent_instruction', ''),
            operation=data['operation'],
        )
        return Response(
            {
                'artifact': DataArtifactSerializer(artifact).data,
                'record': ProvenanceRecordSerializer(record).data,
            },
            status=status.HTTP_201_CREATED,
        )


class PropagateTransferView(APIView):
    """Propagate provenance and taint across an inter-agent transfer or merge."""

    permission_classes = [ProvenanceAccessPermission]

    def post(self, request):
        serializer = PropagateTransferSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data

        artifact = _resolve_artifact(data['artifact_id'])
        source_agent = _resolve_agent(data['source_agent_id'])
        dest_id = data.get('destination_agent_id')
        destination_agent = _resolve_agent(dest_id) if dest_id else None
        sec_res_id = data.get('secondary_resource_id')
        secondary_resource = _resolve_resource(sec_res_id) if sec_res_id else None

        record = ProvenanceService.propagate_transfer(
            artifact=artifact,
            source_agent=source_agent,
            destination_agent=destination_agent,
            parent_instruction=data.get('parent_instruction', ''),
            transformation_name=data.get('transformation_name', 'TRANSFER'),
            operation=data['operation'],
            secondary_resource=secondary_resource,
            notes=data.get('notes', ''),
        )
        artifact.refresh_from_db()
        return Response(
            {
                'artifact': DataArtifactSerializer(artifact).data,
                'record': ProvenanceRecordSerializer(record).data,
            },
            status=status.HTTP_201_CREATED,
        )


class WorkflowProvenanceChainView(APIView):
    """Inspect complete provenance chains for all artifacts in a workflow."""

    permission_classes = [ProvenanceAccessPermission]

    def get(self, request, workflow_id):
        return Response(ProvenanceService.build_workflow_provenance(workflow_id))
