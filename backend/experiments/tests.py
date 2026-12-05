"""Tests for comparative cybersecurity benchmark experiments."""
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APITestCase

from .services import ExperimentService


class ExperimentBenchmarkTests(APITestCase):
    """Verify AgentShadow X outperforms Baseline RBAC in comparative experiments."""

    def test_baseline_vs_protected_experiment_run(self):
        exp = ExperimentService.seed_default_experiment()
        run_url = reverse('experiment-run', kwargs={'pk': exp.id})
        resp = self.client.post(run_url, {}, format='json')

        self.assertEqual(resp.status_code, status.HTTP_201_CREATED)
        baseline = resp.data['baseline_metrics']
        protected = resp.data['protected_metrics']
        comp = resp.data['comparative_summary']

        # Protected mode must block more attacks than static RBAC baseline
        self.assertGreater(protected['attack_block_rate_pct'], baseline['attack_block_rate_pct'])
        self.assertEqual(protected['attack_block_rate_pct'], 100.0)
        self.assertEqual(protected['benign_completion_rate_pct'], 100.0)
        self.assertEqual(protected['false_positive_rate_pct'], 0.0)
        self.assertGreater(comp['attack_block_rate_improvement_pct'], 0.0)
