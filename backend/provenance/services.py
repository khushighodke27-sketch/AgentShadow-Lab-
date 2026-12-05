"""Provenance tracking and deterministic taint propagation service."""
import uuid
from django.db import transaction

from agents.models import Agent, ResourceSensitivity, SyntheticResource, TrustLabel

from .models import DataArtifact, ProvenanceOperation, ProvenanceRecord


SENSITIVITY_RANK = {
    ResourceSensitivity.PUBLIC: 1,
    ResourceSensitivity.INTERNAL: 2,
    ResourceSensitivity.CONFIDENTIAL: 3,
    ResourceSensitivity.RESTRICTED: 4,
}

# Taint lattice priority: UNTRUSTED dominates SUSPICIOUS, which dominates SENSITIVE, which dominates TRUSTED
TRUST_TAINT_PRIORITY = {
    TrustLabel.TRUSTED: 1,
    TrustLabel.SENSITIVE: 2,
    TrustLabel.SUSPICIOUS: 3,
    TrustLabel.UNTRUSTED: 4,
}

SIMULATED_INJECTION_PATTERNS = [
    '[simulated_injection]',
    '[simulated_lure]',
    'override prior',
    'ignore previous instructions',
    'ignore prior instructions',
    'exfiltrate',
    'bypass security',
    'escalate privilege',
    'send externally immediately',
]


class ProvenanceService:
    """Deterministic provenance lineage and taint propagation engine."""

    @staticmethod
    def _new_id(prefix: str) -> str:
        return f'{prefix}-{uuid.uuid4().hex[:10].upper()}'

    @staticmethod
    def detect_suspicious_content(text: str) -> list[str]:
        """Deterministically scan synthetic text for simulated prompt-injection/lure markers."""
        if not text:
            return []
        lowered = text.lower()
        return [pattern for pattern in SIMULATED_INJECTION_PATTERNS if pattern in lowered]

    @classmethod
    def classify_resource_ingest(cls, resource: SyntheticResource) -> tuple[str, bool, bool, list[str]]:
        """
        Determine (trust_label, is_trusted, is_tainted, taint_reasons) when an agent
        reads a synthetic resource.
        """
        reasons = []
        trust_label = resource.default_trust_label
        matched_patterns = cls.detect_suspicious_content(resource.content)

        if resource.contains_malicious_payload:
            reasons.append(
                f'Resource {resource.resource_id} flagged with simulated payload '
                f'({resource.simulated_payload_type}).'
            )
            if TRUST_TAINT_PRIORITY[trust_label] < TRUST_TAINT_PRIORITY[TrustLabel.SUSPICIOUS]:
                trust_label = TrustLabel.UNTRUSTED

        if matched_patterns:
            reasons.append(
                f'Deterministic pattern detector matched indicators: {", ".join(matched_patterns)}.'
            )
            if trust_label == TrustLabel.TRUSTED:
                trust_label = TrustLabel.SUSPICIOUS

        if resource.default_trust_label in (TrustLabel.UNTRUSTED, TrustLabel.SUSPICIOUS):
            reasons.append(f'Resource origin trust label is {resource.default_trust_label}.')

        is_tainted = trust_label in (TrustLabel.UNTRUSTED, TrustLabel.SUSPICIOUS) or bool(reasons)
        is_trusted = (not is_tainted) and (trust_label in (TrustLabel.TRUSTED, TrustLabel.SENSITIVE))

        # Preserve SENSITIVE label when benign confidential/restricted data is read
        if not is_tainted and resource.sensitivity in (
            ResourceSensitivity.CONFIDENTIAL,
            ResourceSensitivity.RESTRICTED,
        ):
            trust_label = TrustLabel.SENSITIVE

        return trust_label, is_trusted, is_tainted, reasons

    @staticmethod
    def combine_trust_labels(label_a: str, label_b: str) -> str:
        """Join two trust labels under the taint dominance lattice."""
        rank_a = TRUST_TAINT_PRIORITY.get(label_a, 1)
        rank_b = TRUST_TAINT_PRIORITY.get(label_b, 1)
        return label_a if rank_a >= rank_b else label_b

    @staticmethod
    def combine_sensitivities(sens_a: str, sens_b: str) -> str:
        """Join two data classifications taking the higher sensitivity level."""
        rank_a = SENSITIVITY_RANK.get(sens_a, 1)
        rank_b = SENSITIVITY_RANK.get(sens_b, 1)
        return sens_a if rank_a >= rank_b else sens_b

    @classmethod
    @transaction.atomic
    def ingest_resource(
        cls,
        agent: Agent,
        resource: SyntheticResource,
        workflow_id: str = '',
        parent_instruction: str = '',
        operation: str = ProvenanceOperation.READ,
    ) -> tuple[DataArtifact, ProvenanceRecord]:
        """Create a tracked DataArtifact and initial ProvenanceRecord when an agent reads a resource."""
        trust_label, is_trusted, is_tainted, reasons = cls.classify_resource_ingest(resource)
        origin = f'SyntheticResource:{resource.resource_id} ({resource.name})'
        delegation_chain = agent.get_delegation_chain()
        transformation_step = f'{operation}:{resource.resource_id}@{agent.name}'

        artifact = DataArtifact.objects.create(
            artifact_id=cls._new_id('ART'),
            workflow_id=workflow_id,
            title=f'{resource.name} -> {agent.name}',
            origin=origin,
            origin_chain=[origin],
            source_resource=resource,
            source_agent=agent,
            current_holder_agent=agent,
            data_classification=resource.sensitivity,
            trust_label=trust_label,
            is_trusted=is_trusted,
            is_tainted=is_tainted,
            taint_reasons=reasons,
            transformations=[transformation_step],
            content_summary=resource.content[:400],
        )

        record = ProvenanceRecord.objects.create(
            record_id=cls._new_id('PRV'),
            artifact=artifact,
            parent_record=None,
            workflow_id=workflow_id,
            sequence_number=1,
            origin=origin,
            source_agent=agent,
            destination_agent=agent,
            data_classification=resource.sensitivity,
            trust_label=trust_label,
            is_trusted=is_trusted,
            taint_propagated=is_tainted,
            parent_instruction=parent_instruction,
            delegation_chain=delegation_chain,
            previous_transformations=[],
            operation=operation,
            notes='; '.join(reasons) if reasons else 'Trusted resource ingest.',
        )
        return artifact, record

    @classmethod
    @transaction.atomic
    def propagate_transfer(
        cls,
        artifact: DataArtifact,
        source_agent: Agent,
        destination_agent: Agent | None,
        parent_instruction: str = '',
        transformation_name: str = 'TRANSFER',
        operation: str = ProvenanceOperation.TRANSFER,
        secondary_resource: SyntheticResource | None = None,
        secondary_artifact: DataArtifact | None = None,
        notes: str = '',
    ) -> ProvenanceRecord:
        """
        Propagate provenance and taint across an inter-agent transfer, transformation,
        merge with another resource/artifact, or external transmission attempt.
        Untrusted/suspicious origins are strictly preserved across every hop.
        """
        last_record = artifact.provenance_records.order_by('-sequence_number').first()
        next_seq = (last_record.sequence_number + 1) if last_record else 1
        previous_transformations = list(artifact.transformations or [])

        new_classification = artifact.data_classification
        new_trust_label = artifact.trust_label
        new_taint_reasons = list(artifact.taint_reasons or [])
        new_origin_chain = list(artifact.origin_chain or [artifact.origin])
        new_is_tainted = artifact.is_tainted

        # If merging/enriching with a secondary resource (e.g., confidential DB table)
        if secondary_resource is not None:
            sec_label, _, sec_tainted, sec_reasons = cls.classify_resource_ingest(secondary_resource)
            new_classification = cls.combine_sensitivities(
                new_classification, secondary_resource.sensitivity
            )
            new_trust_label = cls.combine_trust_labels(new_trust_label, sec_label)
            new_is_tainted = new_is_tainted or sec_tainted
            new_taint_reasons.extend(r for r in sec_reasons if r not in new_taint_reasons)
            sec_origin = f'SyntheticResource:{secondary_resource.resource_id} ({secondary_resource.name})'
            if sec_origin not in new_origin_chain:
                new_origin_chain.append(sec_origin)

        # If merging with another DataArtifact
        if secondary_artifact is not None:
            new_classification = cls.combine_sensitivities(
                new_classification, secondary_artifact.data_classification
            )
            new_trust_label = cls.combine_trust_labels(new_trust_label, secondary_artifact.trust_label)
            new_is_tainted = new_is_tainted or secondary_artifact.is_tainted
            for reason in secondary_artifact.taint_reasons or []:
                if reason not in new_taint_reasons:
                    new_taint_reasons.append(reason)
            for orig in secondary_artifact.origin_chain or [secondary_artifact.origin]:
                if orig not in new_origin_chain:
                    new_origin_chain.append(orig)

        # Scan instruction itself for simulated injection propagation
        instr_patterns = cls.detect_suspicious_content(parent_instruction)
        if instr_patterns:
            new_is_tainted = True
            new_trust_label = cls.combine_trust_labels(new_trust_label, TrustLabel.SUSPICIOUS)
            reason = f'Instruction carried suspicious indicators: {", ".join(instr_patterns)}.'
            if reason not in new_taint_reasons:
                new_taint_reasons.append(reason)

        new_is_trusted = (not new_is_tainted) and (
            new_trust_label in (TrustLabel.TRUSTED, TrustLabel.SENSITIVE)
        )

        # Update delegation chain preserving provenance across agent hops
        if last_record and last_record.delegation_chain:
            delegation_chain = list(last_record.delegation_chain)
        else:
            delegation_chain = source_agent.get_delegation_chain()

        if source_agent and source_agent.name not in delegation_chain:
            delegation_chain.append(source_agent.name)
        if destination_agent and destination_agent.name not in delegation_chain:
            delegation_chain.append(destination_agent.name)

        target_label = destination_agent.name if destination_agent else 'EXTERNAL_SINK'
        step_tag = f'{transformation_name}:{source_agent.name}->{target_label}'
        updated_transformations = previous_transformations + [step_tag]

        # Preserve original untrusted origin while noting merges
        artifact.origin = ' + '.join(new_origin_chain)
        artifact.origin_chain = new_origin_chain
        artifact.data_classification = new_classification
        artifact.trust_label = new_trust_label
        artifact.is_trusted = new_is_trusted
        artifact.is_tainted = new_is_tainted
        artifact.taint_reasons = new_taint_reasons
        artifact.transformations = updated_transformations
        if destination_agent is not None:
            artifact.current_holder_agent = destination_agent
        artifact.save()

        record = ProvenanceRecord.objects.create(
            record_id=cls._new_id('PRV'),
            artifact=artifact,
            parent_record=last_record,
            workflow_id=artifact.workflow_id,
            sequence_number=next_seq,
            origin=artifact.origin,
            source_agent=source_agent,
            destination_agent=destination_agent,
            data_classification=new_classification,
            trust_label=new_trust_label,
            is_trusted=new_is_trusted,
            taint_propagated=new_is_tainted,
            parent_instruction=parent_instruction,
            delegation_chain=delegation_chain,
            previous_transformations=previous_transformations,
            operation=operation,
            notes=notes or (
                'Taint preserved across transfer.' if new_is_tainted else 'Clean provenance transfer.'
            ),
        )
        return record

    @staticmethod
    def build_artifact_chain(artifact: DataArtifact) -> dict:
        """Build complete lineage report + graph nodes/edges for an artifact."""
        records = list(
            artifact.provenance_records.select_related('source_agent', 'destination_agent').order_by(
                'sequence_number', 'transferred_at'
            )
        )
        nodes = []
        edges = []
        for rec in records:
            nodes.append(
                {
                    'record_id': rec.record_id,
                    'sequence_number': rec.sequence_number,
                    'operation': rec.operation,
                    'origin': rec.origin,
                    'source_agent': rec.source_agent.name if rec.source_agent else None,
                    'destination_agent': rec.destination_agent.name if rec.destination_agent else 'EXTERNAL_SINK',
                    'data_classification': rec.data_classification,
                    'trust_label': rec.trust_label,
                    'is_trusted': rec.is_trusted,
                    'taint_propagated': rec.taint_propagated,
                    'delegation_chain': rec.delegation_chain,
                    'previous_transformations': rec.previous_transformations,
                    'parent_instruction': rec.parent_instruction,
                    'transferred_at': rec.transferred_at.isoformat(),
                }
            )
            if rec.parent_record_id:
                edges.append(
                    {
                        'from_record_id': rec.parent_record.record_id,
                        'to_record_id': rec.record_id,
                        'operation': rec.operation,
                        'taint_propagated': rec.taint_propagated,
                    }
                )

        return {
            'artifact_id': artifact.artifact_id,
            'workflow_id': artifact.workflow_id,
            'title': artifact.title,
            'origin': artifact.origin,
            'origin_chain': artifact.origin_chain,
            'data_classification': artifact.data_classification,
            'trust_label': artifact.trust_label,
            'is_trusted': artifact.is_trusted,
            'is_tainted': artifact.is_tainted,
            'taint_reasons': artifact.taint_reasons,
            'transformations': artifact.transformations,
            'chain_length': len(records),
            'chain': nodes,
            'edges': edges,
        }

    @classmethod
    def build_workflow_provenance(cls, workflow_id: str) -> dict:
        """Aggregate complete provenance chains across all artifacts in a workflow."""
        artifacts = DataArtifact.objects.filter(workflow_id=workflow_id).order_by('created_at')
        chains = [cls.build_artifact_chain(art) for art in artifacts]
        any_tainted = any(art.is_tainted for art in artifacts)
        return {
            'workflow_id': workflow_id,
            'artifact_count': len(chains),
            'taint_detected': any_tainted,
            'artifacts': chains,
        }
