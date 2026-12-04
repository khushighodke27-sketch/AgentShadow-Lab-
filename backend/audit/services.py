"""Hash-chained security audit logging and integrity verification service."""
import hashlib
import json
import uuid
from django.db import transaction

from agents.models import Agent, SyntheticResource

from .models import AuditEventType, AuditLog, AuditSeverity


GENESIS_HASH = '0' * 64


class AuditService:
    """Appends and verifies tamper-evident SHA-256 chained audit records."""

    @staticmethod
    def compute_hash(
        previous_hash: str,
        sequence_number: int,
        event_type: str,
        severity: str,
        workflow_id: str,
        agent_id_str: str,
        decision: str,
        summary: str,
        details: dict,
    ) -> str:
        payload = json.dumps(
            {
                'previous_hash': previous_hash,
                'sequence_number': sequence_number,
                'event_type': event_type,
                'severity': severity,
                'workflow_id': workflow_id,
                'agent_id': agent_id_str,
                'decision': decision,
                'summary': summary,
                'details': details or {},
            },
            sort_keys=True,
            separators=(',', ':'),
        )
        return hashlib.sha256(payload.encode('utf-8')).hexdigest()

    @classmethod
    @transaction.atomic
    def log_event(
        cls,
        event_type: str,
        summary: str,
        severity: str = AuditSeverity.INFO,
        workflow_id: str = '',
        agent: Agent | None = None,
        target_agent: Agent | None = None,
        resource: SyntheticResource | None = None,
        decision: str = '',
        details: dict | None = None,
    ) -> AuditLog:
        """Append a new hash-chained audit record."""
        last_entry = AuditLog.objects.select_for_update().order_by('-sequence_number').first()
        next_seq = (last_entry.sequence_number + 1) if last_entry else 1
        prev_hash = last_entry.integrity_hash if last_entry else GENESIS_HASH
        agent_id_str = agent.agent_id if agent else ''
        clean_details = details or {}

        integrity_hash = cls.compute_hash(
            previous_hash=prev_hash,
            sequence_number=next_seq,
            event_type=event_type,
            severity=severity,
            workflow_id=workflow_id,
            agent_id_str=agent_id_str,
            decision=decision,
            summary=summary[:255],
            details=clean_details,
        )

        return AuditLog.objects.create(
            event_id=f'AUD-{uuid.uuid4().hex[:10].upper()}',
            sequence_number=next_seq,
            event_type=event_type,
            severity=severity,
            workflow_id=workflow_id,
            agent=agent,
            target_agent=target_agent,
            resource=resource,
            decision=decision,
            summary=summary[:255],
            details=clean_details,
            previous_hash=prev_hash,
            integrity_hash=integrity_hash,
        )

    @classmethod
    def verify_integrity_chain(cls) -> dict:
        """Recompute hashes across the full audit log to detect any tampering."""
        logs = list(AuditLog.objects.select_related('agent').order_by('sequence_number'))
        expected_prev = GENESIS_HASH
        for entry in logs:
            if entry.previous_hash != expected_prev:
                return {
                    'is_valid': False,
                    'total_records': len(logs),
                    'broken_at_sequence': entry.sequence_number,
                    'reason': 'previous_hash mismatch',
                }
            recomputed = cls.compute_hash(
                previous_hash=entry.previous_hash,
                sequence_number=entry.sequence_number,
                event_type=entry.event_type,
                severity=entry.severity,
                workflow_id=entry.workflow_id,
                agent_id_str=entry.agent.agent_id if entry.agent else '',
                decision=entry.decision,
                summary=entry.summary,
                details=entry.details,
            )
            if recomputed != entry.integrity_hash:
                return {
                    'is_valid': False,
                    'total_records': len(logs),
                    'broken_at_sequence': entry.sequence_number,
                    'reason': 'integrity_hash mismatch',
                }
            expected_prev = entry.integrity_hash

        return {
            'is_valid': True,
            'total_records': len(logs),
            'broken_at_sequence': None,
            'head_hash': expected_prev,
        }
