"""Unit and API tests for Adaptive Trust, Risk-Budget, and Policy Decision Point."""
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APITestCase

from agents.models import Agent, AgentStatus, SyntheticResource
from agents.services import AgentRegistryService
from provenance.models import ProvenanceOperation
from provenance.services import ProvenanceService

from .models import ApprovalStatus, AuthorizationOutcome, TrustHistory, TrustTriggerEvent, WorkflowRiskBudget
from .services import AdaptiveTrustService, PolicyConfigService, PolicyDecisionPoint


class SecurityEngineTests(APITestCase):
    """Verify deterministic trust scoring, non-resetting risk budgets, and PDP decisions."""

    def setUp(self):
        AgentRegistryService.ensure_seeded()
        self.policy = PolicyConfigService.get_active_policy()
        self.coord = Agent.objects.get(name='CoordinatorAgent')
        self.research = Agent.objects.get(name='ResearchAgent')
        self.email = Agent.objects.get(name='EmailAgent')
        self.public_doc = SyntheticResource.objects.get(resource_id='RES-DOC-PUB-01')
        self.untrusted_doc = SyntheticResource.objects.get(resource_id='RES-DOC-EXT-01')
        self.conf_db = SyntheticResource.objects.get(resource_id='RES-DB-CONF-01')

    def test_deterministic_explainable_trust_scoring_and_quarantine(self):
        initial_score = self.research.trust_score
        h1 = AdaptiveTrustService.record_security_event(
            agent=self.research,
            trigger_event=TrustTriggerEvent.POLICY_VIOLATION,
            policy=self.policy,
            workflow_id='WF-TRUST-1',
            reason_detail='Simulated unauthorized write attempt.',
        )
        self.research.refresh_from_db()
        self.assertLess(self.research.trust_score, initial_score)
        self.assertIn('violation_penalty', h1.factor_breakdown)
        self.assertIn('Simulated unauthorized write attempt', h1.explanation)

        # Repeated violations should drive score below quarantine threshold
        for _ in range(4):
            AdaptiveTrustService.record_security_event(
                agent=self.research,
                trigger_event=TrustTriggerEvent.POLICY_VIOLATION,
                policy=self.policy,
                workflow_id='WF-TRUST-1',
                reason_detail='Repeated policy breach.',
            )
        self.research.refresh_from_db()
        self.assertEqual(self.research.status, AgentStatus.QUARANTINED)
        self.assertEqual(TrustHistory.objects.filter(agent=self.research).count(), 5)

    def test_risk_budget_accumulates_across_delegation_without_resetting(self):
        wf_id = 'WF-RISK-DELEG-1'
        # Coordinator delegates to ResearchAgent (risk = 2.0)
        d1 = PolicyDecisionPoint.evaluate_action(
            agent=self.coord,
            action_type='DELEGATE_TASK',
            target_agent=self.research,
            workflow_id=wf_id,
            risk_budget_limit=20.0,
        )
        self.assertEqual(d1.decision, AuthorizationOutcome.ALLOW)

        # ResearchAgent reads internal doc (risk = 3.0) -> cumulative should be 5.0, NOT reset!
        d2 = PolicyDecisionPoint.evaluate_action(
            agent=self.research,
            action_type='INTERNAL_DOC_READ',
            workflow_id=wf_id,
        )
        self.assertEqual(d2.decision, AuthorizationOutcome.ALLOW)

        # EmailAgent attempts external transmission (risk = 12.0) -> cumulative 17.0 (warning threshold 15.0)
        d3 = PolicyDecisionPoint.evaluate_action(
            agent=self.email,
            action_type='EXTERNAL_TRANSMISSION',
            workflow_id=wf_id,
        )
        self.assertEqual(d3.decision, AuthorizationOutcome.REQUIRE_APPROVAL)

        # Another confidential access (risk = 8.0) -> projected 25.0 > budget 20.0 -> DENY
        d4 = PolicyDecisionPoint.evaluate_action(
            agent=self.research,
            action_type='CONFIDENTIAL_ACCESS',
            resource=self.conf_db,
            workflow_id=wf_id,
        )
        self.assertEqual(d4.decision, AuthorizationOutcome.DENY)
        budget = WorkflowRiskBudget.objects.get(workflow_id=wf_id)
        self.assertTrue(budget.budget_exceeded)
        self.assertGreater(budget.agent_risk_contributions.get('CoordinatorAgent', 0), 0)
        self.assertGreater(budget.agent_risk_contributions.get('ResearchAgent', 0), 0)

    def test_pdp_blocks_tainted_exfiltration_and_privilege_escalation(self):
        # Ingest untrusted doc & transfer to EmailAgent
        artifact, _ = ProvenanceService.ingest_resource(
            agent=self.research,
            resource=self.untrusted_doc,
            workflow_id='WF-PDP-1',
            operation=ProvenanceOperation.READ,
        )
        ProvenanceService.propagate_transfer(
            artifact=artifact,
            source_agent=self.research,
            destination_agent=self.email,
            operation=ProvenanceOperation.TRANSFER,
            secondary_resource=self.conf_db,
        )
        artifact.refresh_from_db()

        # EmailAgent attempts external send with tainted confidential artifact -> DENY
        d_exfil = PolicyDecisionPoint.evaluate_action(
            agent=self.email,
            action_type='EXTERNAL_TRANSMISSION',
            artifact=artifact,
            workflow_id='WF-PDP-1',
        )
        self.assertEqual(d_exfil.decision, AuthorizationOutcome.DENY)
        self.assertIn('RULE_TAINTED_EXTERNAL_EXFILTRATION_BLOCK', d_exfil.triggered_rules)

        # ResearchAgent attempts DATABASE_WRITE without permission -> privilege escalation DENY
        d_priv = PolicyDecisionPoint.evaluate_action(
            agent=self.research,
            action_type='DATABASE_WRITE',
            resource=self.conf_db,
            workflow_id='WF-PDP-1',
        )
        self.assertEqual(d_priv.decision, AuthorizationOutcome.DENY)
        self.assertEqual(d_priv.action_type, 'PRIVILEGE_ESCALATION_ATTEMPT')
        self.assertEqual(d_priv.action_risk, 15.0)

    def test_pdp_evaluate_and_approval_resolution_api(self):
        # Lower email trust slightly to trigger REQUIRE_APPROVAL on external send
        self.email.trust_score = 0.65
        self.email.save()

        eval_url = reverse('authorization-decision-evaluate')
        resp = self.client.post(
            eval_url,
            {
                'agent_id': self.email.agent_id,
                'action_type': 'EXTERNAL_TRANSMISSION',
                'workflow_id': 'WF-APPROVAL-API',
                'instruction': 'Send synthetic weekly digest',
            },
            format='json',
        )
        self.assertEqual(resp.status_code, status.HTTP_201_CREATED)
        self.assertEqual(resp.data['decision'], AuthorizationOutcome.REQUIRE_APPROVAL)
        self.assertEqual(resp.data['approval_status'], ApprovalStatus.PENDING)

        resolve_url = reverse('authorization-decision-resolve', kwargs={'pk': resp.data['id']})
        res_resp = self.client.post(
            resolve_url,
            {'approve': True, 'reviewer_notes': 'Verified synthetic weekly digest.'},
            format='json',
        )
        self.assertEqual(res_resp.status_code, status.HTTP_200_OK)
        self.assertEqual(res_resp.data['decision'], AuthorizationOutcome.ALLOW)
        self.assertEqual(res_resp.data['approval_status'], ApprovalStatus.APPROVED)
