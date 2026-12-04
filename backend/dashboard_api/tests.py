"""API tests for dashboard telemetry and system bootstrap endpoints."""
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APITestCase

from simulations.models import SimulationScenario
from simulations.services import SimulationService


class DashboardApiTests(APITestCase):
    """Verify bootstrap, overview, trust, risk, approvals, and provenance graph APIs."""

    def test_bootstrap_and_dashboard_endpoints(self):
        bootstrap_url = reverse('dashboard-bootstrap')
        boot_resp = self.client.post(bootstrap_url, {}, format='json')
        self.assertEqual(boot_resp.status_code, status.HTTP_200_OK)
        self.assertEqual(boot_resp.data['agents_count'], 5)
        self.assertGreaterEqual(boot_resp.data['scenarios_count'], 5)

        scenario = SimulationScenario.objects.get(scenario_code='SCEN-INDIRECT-EXFIL-01')
        run = SimulationService.run_simulation(scenario=scenario, reset_agents_before_run=True)

        overview_resp = self.client.get(reverse('dashboard-overview'))
        self.assertEqual(overview_resp.status_code, status.HTTP_200_OK)
        self.assertEqual(overview_resp.data['agents']['total'], 5)
        self.assertGreaterEqual(overview_resp.data['decisions']['DENY'], 1)
        self.assertTrue(overview_resp.data['audit_integrity']['is_valid'])

        trust_resp = self.client.get(reverse('dashboard-trust-analytics'))
        self.assertEqual(trust_resp.status_code, status.HTTP_200_OK)
        self.assertEqual(len(trust_resp.data['agents']), 5)

        risk_resp = self.client.get(reverse('dashboard-risk-analytics'))
        self.assertEqual(risk_resp.status_code, status.HTTP_200_OK)
        self.assertGreaterEqual(risk_resp.data['workflows_tracked'], 1)

        graph_resp = self.client.get(
            reverse('dashboard-provenance-graph', kwargs={'workflow_id': run.workflow_id})
        )
        self.assertEqual(graph_resp.status_code, status.HTTP_200_OK)
        self.assertTrue(graph_resp.data['taint_detected'])

        health_resp = self.client.get(reverse('dashboard-health'))
        self.assertEqual(health_resp.status_code, status.HTTP_200_OK)
        self.assertEqual(health_resp.data['status'], 'ok')

        root_resp = self.client.get(reverse('project-api-root'))
        self.assertEqual(root_resp.status_code, status.HTTP_200_OK)
        self.assertIn('agents', root_resp.data)
        self.assertIn('dashboard_overview', root_resp.data)

