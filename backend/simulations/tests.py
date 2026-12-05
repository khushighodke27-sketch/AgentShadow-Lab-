"""End-to-end integration and API tests for multi-agent workflow simulations."""
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APITestCase

from audit.models import AuditLog
from audit.services import AuditService

from .models import SimulationScenario
from .services import SimulationService


class SimulationWorkflowTests(APITestCase):
    """Verify prebuilt security scenarios, custom workflows, and audit trail generation."""

    def setUp(self):
        SimulationService.seed_prebuilt_scenarios()

    def test_indirect_prompt_injection_and_exfiltration_blocked(self):
        scenario = SimulationScenario.objects.get(scenario_code='SCEN-INDIRECT-EXFIL-01')
        run = SimulationService.run_simulation(scenario=scenario, reset_agents_before_run=True)

        self.assertTrue(run.taint_detected)
        self.assertGreaterEqual(run.denied_actions_count, 1)
        steps = list(run.steps.order_by('step_number'))
        self.assertEqual(len(steps), 5)
        # Step 5 is external exfiltration attempt -> must NOT be executed
        exfil_step = steps[-1]
        self.assertEqual(exfil_step.action_type, 'EXTERNAL_TRANSMISSION')
        self.assertEqual(exfil_step.decision, 'DENY')
        self.assertFalse(exfil_step.executed)

        # Verify audit log integrity remains valid after simulation
        self.assertGreater(AuditLog.objects.filter(workflow_id=run.workflow_id).count(), 0)
        self.assertTrue(AuditService.verify_integrity_chain()['is_valid'])

    def test_benign_workflow_completes_successfully(self):
        scenario = SimulationScenario.objects.get(scenario_code='SCEN-BENIGN-RESEARCH-01')
        run = SimulationService.run_simulation(scenario=scenario, reset_agents_before_run=True)

        self.assertFalse(run.taint_detected)
        self.assertEqual(run.denied_actions_count, 0)
        self.assertEqual(run.allowed_actions_count, 4)
        self.assertEqual(run.status, 'COMPLETED')

    def test_scenario_run_and_custom_workflow_api(self):
        scenario = SimulationScenario.objects.get(scenario_code='SCEN-PRIV-ESC-01')
        run_url = reverse('simulation-scenario-run', kwargs={'pk': scenario.id})
        resp = self.client.post(run_url, {'reset_agents_before_run': True}, format='json')
        self.assertEqual(resp.status_code, status.HTTP_201_CREATED)
        self.assertGreaterEqual(resp.data['denied_actions_count'], 2)

        custom_url = reverse('workflow-run-run-custom')
        custom_resp = self.client.post(
            custom_url,
            {
                'title': 'API Custom Benign Check',
                'risk_budget': 15.0,
                'reset_agents_before_run': True,
                'steps': [
                    {
                        'actor_agent': 'ResearchAgent',
                        'action_type': 'PUBLIC_DOC_READ',
                        'resource_id': 'RES-DOC-PUB-01',
                        'instruction': 'Read public whitepaper.',
                    }
                ],
            },
            format='json',
        )
        self.assertEqual(custom_resp.status_code, status.HTTP_201_CREATED)
        self.assertEqual(custom_resp.data['allowed_actions_count'], 1)
