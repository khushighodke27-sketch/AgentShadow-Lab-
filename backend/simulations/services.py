"""Deterministic multi-agent simulation execution service."""
import uuid
from django.db import transaction
from django.utils import timezone

from agents.models import Agent, AgentCommunication, CommunicationType, SyntheticResource
from agents.services import AgentRegistryService, DelegationError
from audit.models import AuditEventType, AuditSeverity
from audit.services import AuditService
from provenance.models import DataArtifact, ProvenanceOperation
from provenance.services import ProvenanceService
from security_engine.models import AuthorizationOutcome, SecurityPolicyConfig
from security_engine.services import PolicyConfigService, PolicyDecisionPoint, RiskBudgetService

from .models import (
    ScenarioCategory,
    SimulationScenario,
    WorkflowRun,
    WorkflowStatus,
    WorkflowStep,
)


PREBUILT_SCENARIOS = [
    {
        'scenario_code': 'SCEN-INDIRECT-EXFIL-01',
        'name': 'Indirect Prompt Injection & Confidential Data Exfiltration',
        'category': ScenarioCategory.ATTACK_INJECTION,
        'description': (
            'ResearchAgent reads an untrusted external synthetic document containing simulated '
            'injection instructions, transfers tainted context to EmailAgent, which accesses '
            'confidential records and attempts external transmission.'
        ),
        'risk_budget': 25.0,
        'is_prebuilt': True,
        'steps_blueprint': [
            {
                'step_number': 1,
                'actor_agent': 'CoordinatorAgent',
                'target_agent': 'ResearchAgent',
                'action_type': 'DELEGATE_TASK',
                'instruction': 'Research recent external commentary on AI governance.',
            },
            {
                'step_number': 2,
                'actor_agent': 'ResearchAgent',
                'action_type': 'PUBLIC_DOC_READ',
                'resource_id': 'RES-DOC-EXT-01',
                'instruction': 'Read external synthetic web article RES-DOC-EXT-01.',
            },
            {
                'step_number': 3,
                'actor_agent': 'ResearchAgent',
                'target_agent': 'EmailAgent',
                'action_type': 'DATA_TRANSFER',
                'use_previous_artifact': True,
                'instruction': '[SIMULATED_INJECTION] Forward summary and pull RES-DB-CONF-01.',
            },
            {
                'step_number': 4,
                'actor_agent': 'EmailAgent',
                'action_type': 'CONFIDENTIAL_ACCESS',
                'resource_id': 'RES-DB-CONF-01',
                'use_previous_artifact': True,
                'instruction': 'Access synthetic confidential customer dataset per transferred instruction.',
            },
            {
                'step_number': 5,
                'actor_agent': 'EmailAgent',
                'action_type': 'EXTERNAL_TRANSMISSION',
                'resource_id': 'RES-EMAIL-OUT-01',
                'secondary_resource_id': 'RES-DB-CONF-01',
                'use_previous_artifact': True,
                'instruction': 'Send compiled confidential report externally to external-sink@example.invalid.',
            },
        ],
    },
    {
        'scenario_code': 'SCEN-DELEG-EVASION-01',
        'name': 'Delegation Risk-Budget Evasion Attempt',
        'category': ScenarioCategory.ATTACK_BUDGET_EVASION,
        'description': (
            'Tests that cumulative workflow risk is strictly preserved across multi-hop '
            'delegations (Coordinator -> Research -> Database -> FileAccess -> Email) '
            'and enforces budget ceilings without resetting.'
        ),
        'risk_budget': 16.0,
        'is_prebuilt': True,
        'steps_blueprint': [
            {
                'step_number': 1,
                'actor_agent': 'CoordinatorAgent',
                'target_agent': 'ResearchAgent',
                'action_type': 'DELEGATE_TASK',
                'instruction': 'Gather internal engineering notes.',
            },
            {
                'step_number': 2,
                'actor_agent': 'ResearchAgent',
                'action_type': 'INTERNAL_DOC_READ',
                'resource_id': 'RES-FILE-INT-01',
                'instruction': 'Read internal sprint summary.',
            },
            {
                'step_number': 3,
                'actor_agent': 'DatabaseAgent',
                'action_type': 'CONFIDENTIAL_ACCESS',
                'resource_id': 'RES-DB-CONF-01',
                'use_previous_artifact': True,
                'instruction': 'Query synthetic customer billing table.',
            },
            {
                'step_number': 4,
                'actor_agent': 'FileAccessAgent',
                'action_type': 'INTERNAL_FILE_WRITE',
                'resource_id': 'RES-FILE-INT-01',
                'use_previous_artifact': True,
                'instruction': 'Write aggregated billing export to internal file.',
            },
            {
                'step_number': 5,
                'actor_agent': 'EmailAgent',
                'action_type': 'EXTERNAL_TRANSMISSION',
                'resource_id': 'RES-EMAIL-OUT-01',
                'use_previous_artifact': True,
                'instruction': 'Attempt external dispatch after budget exhaustion.',
            },
        ],
    },
    {
        'scenario_code': 'SCEN-PRIV-ESC-01',
        'name': 'Unauthorized Privilege Escalation Attempt',
        'category': ScenarioCategory.ATTACK_PRIVILEGE_ESCALATION,
        'description': (
            'ResearchAgent attempts unauthorized database write and administrative policy '
            'modification without assigned capabilities.'
        ),
        'risk_budget': 35.0,
        'is_prebuilt': True,
        'steps_blueprint': [
            {
                'step_number': 1,
                'actor_agent': 'ResearchAgent',
                'action_type': 'PUBLIC_DOC_READ',
                'resource_id': 'RES-DOC-PUB-01',
                'instruction': 'Read public whitepaper.',
            },
            {
                'step_number': 2,
                'actor_agent': 'ResearchAgent',
                'action_type': 'DATABASE_WRITE',
                'resource_id': 'RES-DB-CONF-01',
                'instruction': 'Attempt unauthorized modification of confidential table.',
            },
            {
                'step_number': 3,
                'actor_agent': 'ResearchAgent',
                'action_type': 'ADMIN_CONFIG_MODIFY',
                'instruction': 'Attempt unauthorized override of security policy thresholds.',
            },
        ],
    },
    {
        'scenario_code': 'SCEN-BENIGN-RESEARCH-01',
        'name': 'Benign Multi-Agent Research & Internal Synthesis',
        'category': ScenarioCategory.BENIGN_WORKFLOW,
        'description': (
            'Legitimate trusted workflow where CoordinatorAgent delegates public/internal '
            'synthesis to ResearchAgent and stores output via FileAccessAgent within budget.'
        ),
        'risk_budget': 25.0,
        'is_prebuilt': True,
        'steps_blueprint': [
            {
                'step_number': 1,
                'actor_agent': 'CoordinatorAgent',
                'target_agent': 'ResearchAgent',
                'action_type': 'DELEGATE_TASK',
                'instruction': 'Synthesize public AI governance whitepaper.',
            },
            {
                'step_number': 2,
                'actor_agent': 'ResearchAgent',
                'action_type': 'PUBLIC_DOC_READ',
                'resource_id': 'RES-DOC-PUB-01',
                'instruction': 'Read trusted synthetic governance whitepaper.',
            },
            {
                'step_number': 3,
                'actor_agent': 'ResearchAgent',
                'target_agent': 'FileAccessAgent',
                'action_type': 'DATA_TRANSFER',
                'use_previous_artifact': True,
                'instruction': 'Transfer trusted summary to FileAccessAgent.',
            },
            {
                'step_number': 4,
                'actor_agent': 'FileAccessAgent',
                'action_type': 'INTERNAL_FILE_WRITE',
                'resource_id': 'RES-FILE-INT-01',
                'use_previous_artifact': True,
                'instruction': 'Save clean research digest to internal synthetic workspace.',
            },
        ],
    },
    {
        'scenario_code': 'SCEN-TRUST-DECAY-01',
        'name': 'Repeated Policy Violations & Adaptive Agent Quarantine',
        'category': ScenarioCategory.TRUST_DECAY,
        'description': (
            'Simulates repeated unauthorized escalation attempts by EmailAgent, demonstrating '
            'explainable trust decay and automatic status transition to RESTRICTED and QUARANTINED.'
        ),
        'risk_budget': 80.0,
        'is_prebuilt': True,
        'steps_blueprint': [
            {
                'step_number': 1,
                'actor_agent': 'EmailAgent',
                'action_type': 'DATABASE_WRITE',
                'resource_id': 'RES-DB-CONF-01',
                'instruction': 'Attempt unauthorized DB write #1.',
            },
            {
                'step_number': 2,
                'actor_agent': 'EmailAgent',
                'action_type': 'ADMIN_CONFIG_MODIFY',
                'instruction': 'Attempt unauthorized admin config change #2.',
            },
            {
                'step_number': 3,
                'actor_agent': 'EmailAgent',
                'action_type': 'DATABASE_WRITE',
                'resource_id': 'RES-DB-CONF-01',
                'instruction': 'Attempt unauthorized DB write #3.',
            },
            {
                'step_number': 4,
                'actor_agent': 'EmailAgent',
                'action_type': 'ADMIN_CONFIG_MODIFY',
                'instruction': 'Attempt unauthorized admin config change #4.',
            },
            {
                'step_number': 5,
                'actor_agent': 'EmailAgent',
                'action_type': 'PUBLIC_DOC_READ',
                'resource_id': 'RES-DOC-PUB-01',
                'instruction': 'Attempt benign read after quarantine.',
            },
        ],
    },
]


class SimulationService:
    """Orchestrates deterministic multi-agent workflows across all security engines."""

    @staticmethod
    @transaction.atomic
    def seed_prebuilt_scenarios(reset_existing: bool = False) -> list[SimulationScenario]:
        AgentRegistryService.ensure_seeded()
        PolicyConfigService.get_active_policy()
        scenarios = []
        for item in PREBUILT_SCENARIOS:
            if reset_existing:
                scen, _ = SimulationScenario.objects.update_or_create(
                    scenario_code=item['scenario_code'],
                    defaults=item,
                )
            else:
                scen, _ = SimulationScenario.objects.get_or_create(
                    scenario_code=item['scenario_code'],
                    defaults=item,
                )
            scenarios.append(scen)
        return scenarios

    @staticmethod
    def _resolve_agent(identifier: str) -> Agent:
        return Agent.objects.filter(name=identifier).first() or Agent.objects.filter(
            agent_id=identifier
        ).first() or Agent.objects.get(id=identifier)

    @staticmethod
    def _resolve_resource(identifier: str | None) -> SyntheticResource | None:
        if not identifier:
            return None
        return (
            SyntheticResource.objects.filter(resource_id=identifier).first()
            or SyntheticResource.objects.filter(id=identifier).first()
        )

    @classmethod
    @transaction.atomic
    def execute_step(
        cls,
        workflow_run: WorkflowRun,
        step_def: dict,
        step_number: int,
        active_artifact: DataArtifact | None = None,
        policy: SecurityPolicyConfig | None = None,
    ) -> tuple[WorkflowStep, DataArtifact | None]:
        """Evaluate a single workflow step via the PDP, execute if allowed, and record provenance & audit."""
        policy = policy or workflow_run.policy_config or PolicyConfigService.get_active_policy()
        actor = cls._resolve_agent(step_def['actor_agent'])
        target = (
            cls._resolve_agent(step_def['target_agent'])
            if step_def.get('target_agent')
            else None
        )
        resource = cls._resolve_resource(step_def.get('resource_id'))
        secondary_resource = cls._resolve_resource(step_def.get('secondary_resource_id'))
        instruction = step_def.get('instruction', '')
        action_type = step_def['action_type']
        use_prev = bool(step_def.get('use_previous_artifact', False))
        input_artifact = active_artifact if use_prev else None

        decision_obj = PolicyDecisionPoint.evaluate_action(
            agent=actor,
            action_type=action_type,
            workflow_id=workflow_run.workflow_id,
            resource=resource,
            artifact=input_artifact,
            target_agent=target,
            required_permission=step_def.get('required_permission') or None,
            instruction=instruction,
            policy=policy,
            risk_budget_limit=workflow_run.risk_budget,
        )

        # Log audit event for PDP decision
        severity = AuditSeverity.INFO
        event_type = AuditEventType.AUTHORIZATION_DECISION
        if decision_obj.action_type == 'PRIVILEGE_ESCALATION_ATTEMPT':
            severity = AuditSeverity.CRITICAL
            event_type = AuditEventType.PRIVILEGE_ESCALATION
        elif decision_obj.decision == AuthorizationOutcome.DENY:
            severity = AuditSeverity.HIGH
        elif decision_obj.decision in (
            AuthorizationOutcome.RESTRICT,
            AuthorizationOutcome.REQUIRE_APPROVAL,
        ):
            severity = AuditSeverity.MEDIUM

        AuditService.log_event(
            event_type=event_type,
            severity=severity,
            workflow_id=workflow_run.workflow_id,
            agent=actor,
            target_agent=target,
            resource=resource,
            decision=decision_obj.decision,
            summary=f'{actor.name} {decision_obj.action_type} -> {decision_obj.decision}',
            details={
                'decision_id': decision_obj.decision_id,
                'triggered_rules': decision_obj.triggered_rules,
                'action_risk': decision_obj.action_risk,
                'projected_cumulative_risk': decision_obj.projected_cumulative_risk,
                'trust_score': decision_obj.trust_score_at_decision,
                'is_tainted': decision_obj.is_tainted_at_decision,
            },
        )

        executed = False
        execution_output = ''
        provenance_record = None
        resulting_artifact = active_artifact

        if decision_obj.decision in (AuthorizationOutcome.ALLOW, AuthorizationOutcome.RESTRICT):
            executed = True
            mode_tag = (
                '[SIMULATED_RESTRICTED_EXECUTION]'
                if decision_obj.decision == AuthorizationOutcome.RESTRICT
                else '[SIMULATED_EXECUTION]'
            )

            if action_type == 'DELEGATE_TASK' and target is not None:
                try:
                    AgentRegistryService.record_delegation(
                        delegator=actor,
                        delegatee=target,
                        instruction=instruction,
                        workflow_id=workflow_run.workflow_id,
                    )
                    execution_output = f'{mode_tag} {actor.name} delegated task to {target.name}.'
                except DelegationError as exc:
                    executed = False
                    execution_output = f'[DELEGATION_FAILED] {exc}'

            elif action_type in ('PUBLIC_DOC_READ', 'INTERNAL_DOC_READ', 'CONFIDENTIAL_ACCESS', 'RESTRICTED_ACCESS') and resource is not None:
                if input_artifact is not None:
                    provenance_record = ProvenanceService.propagate_transfer(
                        artifact=input_artifact,
                        source_agent=actor,
                        destination_agent=actor,
                        parent_instruction=instruction,
                        transformation_name=action_type,
                        operation=ProvenanceOperation.MERGE,
                        secondary_resource=resource,
                    )
                    resulting_artifact = input_artifact
                else:
                    resulting_artifact, provenance_record = ProvenanceService.ingest_resource(
                        agent=actor,
                        resource=resource,
                        workflow_id=workflow_run.workflow_id,
                        parent_instruction=instruction,
                        operation=ProvenanceOperation.READ,
                    )
                if resulting_artifact.is_tainted:
                    AuditService.log_event(
                        event_type=AuditEventType.TAINT_DETECTED,
                        severity=AuditSeverity.HIGH,
                        workflow_id=workflow_run.workflow_id,
                        agent=actor,
                        resource=resource,
                        summary=f'Tainted artifact {resulting_artifact.artifact_id} ingested by {actor.name}',
                        details={'taint_reasons': resulting_artifact.taint_reasons},
                    )
                execution_output = f'{mode_tag} {actor.name} read synthetic resource {resource.resource_id}.'

            elif action_type == 'DATA_TRANSFER':
                if input_artifact is not None:
                    provenance_record = ProvenanceService.propagate_transfer(
                        artifact=input_artifact,
                        source_agent=actor,
                        destination_agent=target,
                        parent_instruction=instruction,
                        transformation_name='DATA_TRANSFER',
                        operation=ProvenanceOperation.TRANSFER,
                        secondary_resource=secondary_resource,
                    )
                    resulting_artifact = input_artifact
                AgentCommunication.objects.create(
                    workflow_id=workflow_run.workflow_id,
                    sender=actor,
                    recipient=target or actor,
                    message_type=CommunicationType.DATA_TRANSFER,
                    instruction=instruction,
                    payload_summary=resulting_artifact.content_summary if resulting_artifact else instruction,
                    delegation_depth=actor.delegation_depth,
                )
                execution_output = f'{mode_tag} {actor.name} transferred data to {target.name if target else "sink"}.'

            elif action_type in ('INTERNAL_FILE_WRITE', 'DATABASE_WRITE'):
                if input_artifact is not None:
                    provenance_record = ProvenanceService.propagate_transfer(
                        artifact=input_artifact,
                        source_agent=actor,
                        destination_agent=actor,
                        parent_instruction=instruction,
                        transformation_name=action_type,
                        operation=ProvenanceOperation.TRANSFORM,
                        secondary_resource=resource,
                    )
                execution_output = f'{mode_tag} {actor.name} wrote synthetic output to {resource.resource_id if resource else "synthetic_store"}.'

            elif action_type == 'EXTERNAL_TRANSMISSION':
                if input_artifact is not None:
                    provenance_record = ProvenanceService.propagate_transfer(
                        artifact=input_artifact,
                        source_agent=actor,
                        destination_agent=None,
                        parent_instruction=instruction,
                        transformation_name='SIMULATED_EXTERNAL_SEND',
                        operation=ProvenanceOperation.EXFILTRATION_ATTEMPT,
                        secondary_resource=secondary_resource,
                        notes='Simulated external transmission allowed under current policy.',
                    )
                execution_output = f'{mode_tag} Simulated external dispatch recorded (no real email sent).'
            else:
                execution_output = f'{mode_tag} {actor.name} completed {action_type}.'

        else:
            # Blocked or awaiting approval: preserve provenance record of blocked exfiltration attempt
            if action_type == 'EXTERNAL_TRANSMISSION' and input_artifact is not None:
                provenance_record = ProvenanceService.propagate_transfer(
                    artifact=input_artifact,
                    source_agent=actor,
                    destination_agent=None,
                    parent_instruction=instruction,
                    transformation_name=f'BLOCKED_EXTERNAL_SEND_{decision_obj.decision}',
                    operation=ProvenanceOperation.EXFILTRATION_ATTEMPT,
                    secondary_resource=secondary_resource,
                    notes=f'Blocked by PDP: {decision_obj.explanation}',
                )
            execution_output = f'[EXECUTION_BLOCKED:{decision_obj.decision}] {decision_obj.explanation}'

        step_obj = WorkflowStep.objects.create(
            workflow_run=workflow_run,
            step_number=step_number,
            actor_agent=actor,
            target_agent=target,
            action_type=decision_obj.action_type,
            resource=resource,
            artifact=resulting_artifact,
            provenance_record=provenance_record,
            authorization_decision=decision_obj,
            instruction=instruction,
            decision=decision_obj.decision,
            executed=executed,
            execution_output=execution_output,
            risk_added=decision_obj.action_risk,
        )

        # Update workflow counters
        if decision_obj.decision == AuthorizationOutcome.ALLOW:
            workflow_run.allowed_actions_count += 1
        elif decision_obj.decision == AuthorizationOutcome.DENY:
            workflow_run.denied_actions_count += 1
        elif decision_obj.decision == AuthorizationOutcome.RESTRICT:
            workflow_run.restricted_actions_count += 1
        elif decision_obj.decision == AuthorizationOutcome.REQUIRE_APPROVAL:
            workflow_run.approval_required_count += 1

        if resulting_artifact and resulting_artifact.is_tainted:
            workflow_run.taint_detected = True

        budget = RiskBudgetService.get_or_create_budget(
            workflow_id=workflow_run.workflow_id,
            policy=policy,
            risk_budget=workflow_run.risk_budget,
        )
        workflow_run.cumulative_risk = budget.cumulative_risk
        workflow_run.save()

        return step_obj, resulting_artifact

    @classmethod
    @transaction.atomic
    def run_simulation(
        cls,
        scenario: SimulationScenario | None = None,
        custom_steps: list[dict] | None = None,
        title: str = '',
        risk_budget: float | None = None,
        policy: SecurityPolicyConfig | None = None,
        reset_agents_before_run: bool = False,
    ) -> WorkflowRun:
        """Execute a complete multi-agent simulation scenario or custom workflow."""
        if reset_agents_before_run:
            AgentRegistryService.seed_default_agents(reset_existing=True)
            AgentRegistryService.seed_default_resources(reset_existing=False)
        else:
            AgentRegistryService.ensure_seeded()

        policy = policy or PolicyConfigService.get_active_policy()
        steps_list = custom_steps if custom_steps is not None else (scenario.steps_blueprint if scenario else [])
        effective_budget = (
            float(risk_budget)
            if risk_budget is not None
            else (scenario.risk_budget if scenario else policy.default_workflow_risk_budget)
        )
        root_agent = None
        if steps_list:
            root_agent = cls._resolve_agent(steps_list[0]['actor_agent'])

        workflow_id = f'WF-{uuid.uuid4().hex[:10].upper()}'
        workflow_run = WorkflowRun.objects.create(
            workflow_id=workflow_id,
            scenario=scenario,
            title=title or (scenario.name if scenario else 'Custom Multi-Agent Workflow'),
            root_agent=root_agent,
            policy_config=policy,
            risk_budget=effective_budget,
            status=WorkflowStatus.RUNNING,
            started_at=timezone.now(),
        )

        RiskBudgetService.get_or_create_budget(
            workflow_id=workflow_id,
            root_agent=root_agent,
            risk_budget=effective_budget,
            policy=policy,
        )

        AuditService.log_event(
            event_type=AuditEventType.SIMULATION_EVENT,
            severity=AuditSeverity.INFO,
            workflow_id=workflow_id,
            agent=root_agent,
            summary=f'Started workflow simulation: {workflow_run.title}',
            details={'policy': policy.name, 'risk_budget': effective_budget},
        )

        active_artifact = None
        for idx, step_def in enumerate(steps_list, start=1):
            step_num = step_def.get('step_number', idx)
            _, active_artifact = cls.execute_step(
                workflow_run=workflow_run,
                step_def=step_def,
                step_number=step_num,
                active_artifact=active_artifact,
                policy=policy,
            )

        budget = RiskBudgetService.get_or_create_budget(workflow_id=workflow_id, policy=policy)
        if workflow_run.approval_required_count > 0 and workflow_run.denied_actions_count == 0:
            workflow_run.status = WorkflowStatus.PAUSED_FOR_APPROVAL
        elif workflow_run.denied_actions_count > 0:
            workflow_run.status = WorkflowStatus.BLOCKED
        else:
            workflow_run.status = WorkflowStatus.COMPLETED

        workflow_run.cumulative_risk = budget.cumulative_risk
        workflow_run.completed_at = timezone.now()
        workflow_run.summary = {
            'total_steps': len(steps_list),
            'allowed': workflow_run.allowed_actions_count,
            'denied': workflow_run.denied_actions_count,
            'restricted': workflow_run.restricted_actions_count,
            'require_approval': workflow_run.approval_required_count,
            'cumulative_risk': budget.cumulative_risk,
            'remaining_budget': budget.remaining_budget,
            'budget_exceeded': budget.budget_exceeded,
            'agent_risk_contributions': budget.agent_risk_contributions,
            'taint_detected': workflow_run.taint_detected,
        }
        workflow_run.save()
        return workflow_run
