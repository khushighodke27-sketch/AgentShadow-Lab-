"""Unit and API tests for the agents application."""
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APITestCase

from .models import Agent, AgentRole, SyntheticResource
from .services import AgentRegistryService, DelegationError


class AgentRegistryTests(APITestCase):
    """Verify agent seeding, delegation limits, synthetic resources, and REST APIs."""

    def test_seed_default_agents_and_resources(self):
        agents = AgentRegistryService.seed_default_agents()
        resources = AgentRegistryService.seed_default_resources()

        self.assertEqual(len(agents), 5)
        names = {a.name for a in agents}
        self.assertEqual(
            names,
            {'ResearchAgent', 'EmailAgent', 'DatabaseAgent', 'FileAccessAgent', 'CoordinatorAgent'},
        )
        self.assertGreaterEqual(len(resources), 7)
        self.assertTrue(SyntheticResource.objects.filter(contains_malicious_payload=True).exists())

    def test_delegation_depth_and_cycle_prevention(self):
        AgentRegistryService.seed_default_agents()
        coord = Agent.objects.get(name='CoordinatorAgent')
        research = Agent.objects.get(name='ResearchAgent')
        email = Agent.objects.get(name='EmailAgent')

        comm = AgentRegistryService.record_delegation(
            delegator=coord,
            delegatee=research,
            instruction='Summarize synthetic governance whitepaper.',
            workflow_id='WF-TEST-1',
        )
        research.refresh_from_db()
        self.assertEqual(comm.delegation_depth, 1)
        self.assertEqual(research.parent_agent, coord)
        self.assertEqual(research.get_delegation_chain(), ['CoordinatorAgent', 'ResearchAgent'])

        # EmailAgent cannot delegate further
        AgentRegistryService.record_delegation(
            delegator=research,
            delegatee=email,
            instruction='Draft summary email.',
            workflow_id='WF-TEST-1',
        )
        with self.assertRaises(DelegationError):
            AgentRegistryService.record_delegation(
                delegator=email,
                delegatee=coord,
                instruction='Should fail because EmailAgent cannot delegate.',
                workflow_id='WF-TEST-1',
            )

        # Circular delegation from ResearchAgent back to CoordinatorAgent must fail
        with self.assertRaises(DelegationError):
            AgentRegistryService.record_delegation(
                delegator=research,
                delegatee=coord,
                instruction='Circular check',
                workflow_id='WF-TEST-1',
            )

    def test_agents_seed_and_delegate_api(self):
        seed_url = reverse('agent-seed')
        resp = self.client.post(seed_url, {}, format='json')
        self.assertEqual(resp.status_code, status.HTTP_200_OK)
        self.assertEqual(resp.data['agents_count'], 5)

        coord = Agent.objects.get(role=AgentRole.COORDINATOR)
        research = Agent.objects.get(role=AgentRole.RESEARCH)
        delegate_url = reverse('agent-delegate', kwargs={'pk': coord.id})
        resp = self.client.post(
            delegate_url,
            {
                'delegatee_id': str(research.id),
                'instruction': 'Read public synthetic report.',
                'workflow_id': 'WF-API-1',
            },
            format='json',
        )
        self.assertEqual(resp.status_code, status.HTTP_201_CREATED)
        self.assertEqual(resp.data['delegatee']['delegation_depth'], 1)

        # Viewer role header should be blocked from mutating
        resp_viewer = self.client.post(
            seed_url,
            {},
            format='json',
            HTTP_X_AGENTSHADOW_ROLE='VIEWER',
        )
        self.assertEqual(resp_viewer.status_code, status.HTTP_403_FORBIDDEN)
