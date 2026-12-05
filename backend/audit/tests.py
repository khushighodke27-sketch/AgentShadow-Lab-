"""Unit and API tests for tamper-evident audit logging."""
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APITestCase

from agents.models import Agent
from agents.services import AgentRegistryService

from .models import AuditEventType, AuditLog, AuditSeverity
from .services import AuditService


class AuditLogTests(APITestCase):
    """Verify hash-chained audit creation, tamper detection, and filtering API."""

    def setUp(self):
        AgentRegistryService.ensure_seeded()
        self.research = Agent.objects.get(name='ResearchAgent')

    def test_hash_chain_creation_and_tamper_detection(self):
        e1 = AuditService.log_event(
            event_type=AuditEventType.SIMULATION_EVENT,
            severity=AuditSeverity.INFO,
            workflow_id='WF-AUD-1',
            agent=self.research,
            summary='Workflow started',
            details={'step': 1},
        )
        e2 = AuditService.log_event(
            event_type=AuditEventType.TAINT_DETECTED,
            severity=AuditSeverity.HIGH,
            workflow_id='WF-AUD-1',
            agent=self.research,
            decision='DENY',
            summary='Tainted external send blocked',
            details={'step': 2},
        )
        self.assertEqual(e2.previous_hash, e1.integrity_hash)

        verify_url = reverse('audit-log-verify-integrity')
        resp = self.client.get(verify_url)
        self.assertEqual(resp.status_code, status.HTTP_200_OK)
        self.assertTrue(resp.data['is_valid'])
        self.assertEqual(resp.data['total_records'], 2)

        # Simulate direct DB tampering and verify detection
        AuditLog.objects.filter(id=e1.id).update(summary='Tampered summary')
        resp_tampered = self.client.get(verify_url)
        self.assertFalse(resp_tampered.data['is_valid'])
        self.assertEqual(resp_tampered.data['broken_at_sequence'], 1)
