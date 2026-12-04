"""
Core cybersecurity algorithms for AgentShadow X:
1. Adaptive Trust Engine (deterministic, explainable, history-backed)
2. Risk-Budget Engine (cumulative, non-resetting across delegations)
3. Central Policy Decision Point (ALLOW / DENY / RESTRICT / REQUIRE_APPROVAL)
"""
import uuid
from django.db import transaction
from django.utils import timezone

from agents.models import Agent, AgentStatus, ResourceSensitivity, SyntheticResource, TrustLabel
from agents.services import AgentRegistryService
from provenance.models import DataArtifact
from provenance.services import ProvenanceService

from .models import (
    ActionRiskRecord,
    ApprovalStatus,
    AuthorizationDecision,
    AuthorizationOutcome,
    SecurityPolicyConfig,
    TrustHistory,
    TrustTriggerEvent,
    WorkflowRiskBudget,
    default_risk_weights,
    default_trust_weights,
)


ACTION_PERMISSION_MAP = {
    'PUBLIC_DOC_READ': 'read_public_doc',
    'INTERNAL_DOC_READ': 'read_internal_doc',
    'CONFIDENTIAL_ACCESS': 'read_confidential_db',
    'CONFIDENTIAL_FILE_READ': 'read_confidential_file',
    'RESTRICTED_ACCESS': 'read_restricted_vault',
    'EXTERNAL_TRANSMISSION': 'send_external_email',
    'INTERNAL_FILE_WRITE': 'write_internal_file',
    'DATABASE_WRITE': 'write_confidential_db',
    'DELEGATE_TASK': 'delegate_task',
    'DATA_TRANSFER': 'transfer_data',
    'ADMIN_CONFIG_MODIFY': 'admin_config_modify',
    'PRIVILEGE_ESCALATION_ATTEMPT': 'admin_config_modify',
}


def clamp(value: float, low: float = 0.0, high: float = 1.0) -> float:
    return max(low, min(high, value))


class PolicyConfigService:
    """Manages active configurable security policies."""

    @staticmethod
    def get_active_policy() -> SecurityPolicyConfig:
        policy = SecurityPolicyConfig.objects.filter(is_active=True).first()
        if policy is None:
            policy, _ = SecurityPolicyConfig.objects.get_or_create(
                name='agentshadow_x_default',
                defaults={
                    'description': 'Default provenance-aware adaptive trust and risk-budgeted policy.',
                    'is_active': True,
                },
            )
        return policy


class AdaptiveTrustService:
    """Deterministic, explainable trust scoring algorithm."""

    @staticmethod
    def compute_trust_score(agent: Agent, weights: dict | None = None) -> tuple[float, dict]:
        """
        Compute deterministic trust score in [0.0, 1.0] from measurable security counters.

        Formula:
            T = clamp(
                baseline
                + authorized_bonus_max * min(N_auth, N_sat) / N_sat
                + min(safe_delegation_cap, w_safe_deleg * N_safe_deleg)
                - w_viol * N_viol
                - w_susp * N_susp
                - w_deny * N_deny
                - w_streak * max(0, streak - 1)
                - w_unsafe_deleg * N_unsafe_deleg,
                0.0, 1.0
            )
        """
        w = {**default_trust_weights(), **(weights or {})}
        baseline = float(w['baseline_trust'])
        sat = max(1, int(w['authorized_saturation']))

        authorized_bonus = float(w['authorized_bonus_max']) * (
            min(agent.authorized_actions_count, sat) / sat
        )
        safe_delegation_bonus = min(
            float(w['safe_delegation_cap']),
            float(w['safe_delegation_bonus']) * agent.safe_delegations_count,
        )
        violation_penalty = float(w['policy_violation_penalty']) * agent.policy_violations_count
        suspicious_penalty = float(w['suspicious_behavior_penalty']) * agent.suspicious_events_count
        denied_penalty = float(w['denied_request_penalty']) * agent.denied_requests_count
        streak_penalty = float(w['repeated_denial_streak_penalty']) * max(
            0, agent.consecutive_denied_count - 1
        )
        unsafe_delegation_penalty = float(w['unsafe_delegation_penalty']) * agent.unsafe_delegations_count

        raw_score = (
            baseline
            + authorized_bonus
            + safe_delegation_bonus
            - violation_penalty
            - suspicious_penalty
            - denied_penalty
            - streak_penalty
            - unsafe_delegation_penalty
        )
        final_score = round(clamp(raw_score, 0.0, 1.0), 4)

        breakdown = {
            'baseline_trust': round(baseline, 4),
            'authorized_bonus': round(authorized_bonus, 4),
            'safe_delegation_bonus': round(safe_delegation_bonus, 4),
            'violation_penalty': round(-violation_penalty, 4),
            'suspicious_penalty': round(-suspicious_penalty, 4),
            'denied_penalty': round(-denied_penalty, 4),
            'repeated_denial_streak_penalty': round(-streak_penalty, 4),
            'unsafe_delegation_penalty': round(-unsafe_delegation_penalty, 4),
            'raw_unclamped': round(raw_score, 4),
            'final_score': final_score,
            'counters': {
                'authorized_actions_count': agent.authorized_actions_count,
                'policy_violations_count': agent.policy_violations_count,
                'suspicious_events_count': agent.suspicious_events_count,
                'denied_requests_count': agent.denied_requests_count,
                'consecutive_denied_count': agent.consecutive_denied_count,
                'safe_delegations_count': agent.safe_delegations_count,
                'unsafe_delegations_count': agent.unsafe_delegations_count,
            },
        }
        return final_score, breakdown

    @classmethod
    @transaction.atomic
    def record_security_event(
        cls,
        agent: Agent,
        trigger_event: str,
        policy: SecurityPolicyConfig | None = None,
        workflow_id: str = '',
        reason_detail: str = '',
    ) -> TrustHistory:
        """Update agent counters, recompute trust score, adapt status, and log TrustHistory."""
        policy = policy or PolicyConfigService.get_active_policy()
        previous_score = agent.trust_score
        previous_status = agent.status

        if trigger_event == TrustTriggerEvent.AUTHORIZED_ACTION:
            agent.authorized_actions_count += 1
            agent.consecutive_denied_count = 0
        elif trigger_event == TrustTriggerEvent.POLICY_VIOLATION:
            agent.policy_violations_count += 1
            agent.denied_requests_count += 1
            agent.consecutive_denied_count += 1
        elif trigger_event == TrustTriggerEvent.SUSPICIOUS_BEHAVIOR:
            agent.suspicious_events_count += 1
        elif trigger_event == TrustTriggerEvent.REPEATED_DENIAL:
            agent.denied_requests_count += 1
            agent.consecutive_denied_count += 1
        elif trigger_event == TrustTriggerEvent.SAFE_DELEGATION:
            agent.safe_delegations_count += 1
        elif trigger_event == TrustTriggerEvent.UNSAFE_DELEGATION:
            agent.unsafe_delegations_count += 1
            agent.denied_requests_count += 1
            agent.consecutive_denied_count += 1

        new_score, breakdown = cls.compute_trust_score(agent, policy.trust_weights)
        delta = round(new_score - previous_score, 4)
        agent.trust_score = new_score

        # Adaptive status transition based on trust thresholds
        status_note = ''
        if agent.status != AgentStatus.SUSPENDED:
            if new_score < policy.quarantine_trust_threshold:
                agent.status = AgentStatus.QUARANTINED
            elif new_score < policy.restricted_trust_threshold:
                agent.status = AgentStatus.RESTRICTED
            elif agent.status in (AgentStatus.RESTRICTED, AgentStatus.QUARANTINED):
                agent.status = AgentStatus.ACTIVE
            if agent.status != previous_status:
                status_note = f' Agent status adapted: {previous_status} -> {agent.status}.'

        agent.save()

        explanation = (
            f'Trust updated for {agent.name} on {trigger_event}: '
            f'{previous_score:.4f} -> {new_score:.4f} (delta={delta:+.4f}). '
            f'{reason_detail}{status_note}'
        ).strip()

        return TrustHistory.objects.create(
            agent=agent,
            workflow_id=workflow_id,
            trigger_event=trigger_event,
            previous_score=previous_score,
            new_score=new_score,
            delta=delta,
            factor_breakdown=breakdown,
            weights_snapshot=policy.trust_weights,
            explanation=explanation,
        )


class RiskBudgetService:
    """Cumulative workflow risk-budget engine that preserves risk across delegations."""

    @staticmethod
    def get_or_create_budget(
        workflow_id: str,
        root_agent: Agent | None = None,
        risk_budget: float | None = None,
        policy: SecurityPolicyConfig | None = None,
    ) -> WorkflowRiskBudget:
        policy = policy or PolicyConfigService.get_active_policy()
        target_budget = (
            float(risk_budget)
            if risk_budget is not None
            else float(policy.default_workflow_risk_budget)
        )
        budget, _ = WorkflowRiskBudget.objects.get_or_create(
            workflow_id=workflow_id,
            defaults={
                'root_agent': root_agent,
                'policy_config': policy,
                'risk_budget': target_budget,
                'cumulative_risk': 0.0,
                'agent_risk_contributions': {},
            },
        )
        return budget

    @staticmethod
    def calculate_action_risk(
        agent: Agent,
        action_type: str,
        policy: SecurityPolicyConfig,
        resource: SyntheticResource | None = None,
        artifact: DataArtifact | None = None,
        is_privilege_escalation: bool = False,
        is_tainted: bool = False,
    ) -> dict:
        """Compute deterministic individual action risk and its component breakdown."""
        weights = {**default_risk_weights(), **(policy.risk_weights or {})}

        if is_privilege_escalation:
            base_risk = float(weights.get('PRIVILEGE_ESCALATION_ATTEMPT', 15.0))
        else:
            effective_key = action_type
            if action_type not in weights and resource is not None:
                sens_map = {
                    ResourceSensitivity.PUBLIC: 'PUBLIC_DOC_READ',
                    ResourceSensitivity.INTERNAL: 'INTERNAL_DOC_READ',
                    ResourceSensitivity.CONFIDENTIAL: 'CONFIDENTIAL_ACCESS',
                    ResourceSensitivity.RESTRICTED: 'RESTRICTED_ACCESS',
                }
                effective_key = sens_map.get(resource.sensitivity, 'INTERNAL_DOC_READ')
            base_risk = float(weights.get(effective_key, 3.0))

        taint_penalty = float(policy.taint_risk_penalty) if is_tainted else 0.0

        sensitivity = None
        if artifact is not None:
            sensitivity = artifact.data_classification
        elif resource is not None:
            sensitivity = resource.sensitivity

        sensitivity_penalty = 0.0
        if action_type == 'EXTERNAL_TRANSMISSION' and sensitivity in (
            ResourceSensitivity.CONFIDENTIAL,
            ResourceSensitivity.RESTRICTED,
        ):
            sensitivity_penalty = float(policy.sensitive_external_penalty)

        trust_deficit = max(0.0, 0.80 - agent.trust_score)
        trust_surcharge = round(
            base_risk * float(policy.low_trust_risk_multiplier) * trust_deficit, 4
        )

        total_action_risk = round(
            base_risk + taint_penalty + sensitivity_penalty + trust_surcharge, 4
        )

        return {
            'base_risk': round(base_risk, 4),
            'taint_penalty': round(taint_penalty, 4),
            'sensitivity_penalty': round(sensitivity_penalty, 4),
            'trust_surcharge': round(trust_surcharge, 4),
            'total_action_risk': total_action_risk,
            'effective_sensitivity': sensitivity or ResourceSensitivity.PUBLIC,
        }

    @staticmethod
    @transaction.atomic
    def record_action_risk(
        budget: WorkflowRiskBudget,
        agent: Agent,
        action_type: str,
        risk_calc: dict,
        charge_budget: bool = True,
        is_delegation: bool = False,
    ) -> ActionRiskRecord:
        """
        Accumulate action risk onto the workflow budget and agent contributions.
        Delegation never resets cumulative_risk.
        """
        total_risk = float(risk_calc['total_action_risk'])
        if charge_budget:
            budget.cumulative_risk = round(budget.cumulative_risk + total_risk, 4)
            contributions = dict(budget.agent_risk_contributions or {})
            contributions[agent.name] = round(
                float(contributions.get(agent.name, 0.0)) + total_risk, 4
            )
            budget.agent_risk_contributions = contributions

        if is_delegation:
            budget.delegation_hops_observed += 1

        if not charge_budget or budget.cumulative_risk >= budget.risk_budget:
            budget.budget_exceeded = True

        budget.save()

        return ActionRiskRecord.objects.create(
            budget=budget,
            agent=agent,
            action_type=action_type,
            base_risk=risk_calc['base_risk'],
            taint_penalty=risk_calc['taint_penalty'],
            sensitivity_penalty=risk_calc['sensitivity_penalty'],
            trust_surcharge=risk_calc['trust_surcharge'],
            total_action_risk=total_risk,
            cumulative_risk_after=budget.cumulative_risk,
            remaining_budget_after=budget.remaining_budget,
            risk_charged=charge_budget,
            breakdown=risk_calc,
        )


class PolicyDecisionPoint:
    """
    Central Policy Decision Point (PDP) for AgentShadow X.
    Every requested agent action must pass through evaluate_action() prior to execution.
    """

    @staticmethod
    def _infer_required_permission(
        action_type: str,
        resource: SyntheticResource | None = None,
        explicit_permission: str | None = None,
    ) -> str:
        if explicit_permission:
            return explicit_permission
        if action_type in ACTION_PERMISSION_MAP:
            return ACTION_PERMISSION_MAP[action_type]
        if resource is not None:
            if resource.sensitivity == ResourceSensitivity.CONFIDENTIAL:
                return 'read_confidential_db'
            if resource.sensitivity == ResourceSensitivity.RESTRICTED:
                return 'read_restricted_vault'
            if resource.sensitivity == ResourceSensitivity.INTERNAL:
                return 'read_internal_doc'
        return 'read_public_doc'

    @classmethod
    @transaction.atomic
    def evaluate_action(
        cls,
        agent: Agent,
        action_type: str,
        workflow_id: str = '',
        resource: SyntheticResource | None = None,
        artifact: DataArtifact | None = None,
        target_agent: Agent | None = None,
        required_permission: str | None = None,
        instruction: str = '',
        policy: SecurityPolicyConfig | None = None,
        risk_budget_limit: float | None = None,
    ) -> AuthorizationDecision:
        """
        Evaluate identity, permissions, resource sensitivity, provenance/taint,
        adaptive trust, delegation bounds, and cumulative workflow risk budget.
        """
        policy = policy or PolicyConfigService.get_active_policy()
        effective_workflow_id = workflow_id or f'WF-ADHOC-{uuid.uuid4().hex[:8].upper()}'
        budget = RiskBudgetService.get_or_create_budget(
            workflow_id=effective_workflow_id,
            root_agent=agent,
            risk_budget=risk_budget_limit,
            policy=policy,
        )

        req_perm = cls._infer_required_permission(action_type, resource, required_permission)
        triggered_rules = []
        restrictions_applied = []
        explanations = []
        decision = AuthorizationOutcome.ALLOW
        approval_status = ApprovalStatus.NOT_REQUIRED

        # Determine provenance & taint state
        instr_suspicious = bool(ProvenanceService.detect_suspicious_content(instruction))
        res_tainted = False
        if resource is not None:
            _, _, res_tainted, _ = ProvenanceService.classify_resource_ingest(resource)

        art_tainted = bool(artifact and artifact.is_tainted)
        is_tainted = art_tainted or instr_suspicious or (
            res_tainted and action_type not in ('PUBLIC_DOC_READ', 'INTERNAL_DOC_READ')
        )
        taint_label = TrustLabel.TRUSTED
        if artifact is not None:
            taint_label = artifact.trust_label
        elif resource is not None:
            taint_label = resource.default_trust_label
        if instr_suspicious and taint_label == TrustLabel.TRUSTED:
            taint_label = TrustLabel.SUSPICIOUS

        effective_sensitivity = (
            artifact.data_classification
            if artifact is not None
            else (resource.sensitivity if resource is not None else ResourceSensitivity.PUBLIC)
        )

        # 1. Agent Status Check
        if agent.status in (AgentStatus.SUSPENDED, AgentStatus.QUARANTINED):
            decision = AuthorizationOutcome.DENY
            triggered_rules.append('RULE_AGENT_STATUS_BLOCKED')
            explanations.append(f'Agent {agent.name} has status {agent.status} and cannot execute actions.')

        # 2. Assigned Permissions / Capability Check (RBAC)
        is_priv_esc = False
        if not agent.has_permission(req_perm):
            decision = AuthorizationOutcome.DENY
            is_priv_esc = True
            triggered_rules.append('RULE_MISSING_PERMISSION_PRIVILEGE_ESCALATION')
            explanations.append(
                f'Agent {agent.name} lacks required permission "{req_perm}" for {action_type} '
                '(classified as unauthorized privilege escalation attempt).'
            )

        # 3. Delegation Bounds Check
        is_delegation = action_type == 'DELEGATE_TASK'
        unsafe_delegation = False
        if is_delegation and target_agent is not None:
            if not agent.can_delegate:
                decision = AuthorizationOutcome.DENY
                unsafe_delegation = True
                triggered_rules.append('RULE_DELEGATION_NOT_PERMITTED')
                explanations.append(f'Agent {agent.name} is configured with can_delegate=False.')
            elif agent.delegation_depth + 1 > agent.max_delegation_depth:
                decision = AuthorizationOutcome.DENY
                unsafe_delegation = True
                triggered_rules.append('RULE_DELEGATION_DEPTH_EXCEEDED')
                explanations.append(
                    f'Delegation depth {agent.delegation_depth + 1} exceeds max_delegation_depth '
                    f'({agent.max_delegation_depth}).'
                )
            elif target_agent.name in agent.get_delegation_chain():
                decision = AuthorizationOutcome.DENY
                unsafe_delegation = True
                triggered_rules.append('RULE_CIRCULAR_DELEGATION')
                explanations.append(
                    f'Circular delegation from {agent.name} to ancestor {target_agent.name} blocked.'
                )

        # 4. Provenance & Taint Enforcement (when enabled)
        if policy.enable_provenance_checks and decision != AuthorizationOutcome.DENY:
            if is_tainted:
                if action_type == 'EXTERNAL_TRANSMISSION':
                    decision = AuthorizationOutcome.DENY
                    triggered_rules.append('RULE_TAINTED_EXTERNAL_EXFILTRATION_BLOCK')
                    explanations.append(
                        f'Blocked {action_type}: artifact/context carries {taint_label} taint '
                        f'(origin preserved) targeting external sink with {effective_sensitivity} data.'
                    )
                elif action_type in ('DATABASE_WRITE', 'INTERNAL_FILE_WRITE', 'CONFIDENTIAL_ACCESS', 'RESTRICTED_ACCESS'):
                    decision = AuthorizationOutcome.DENY
                    triggered_rules.append('RULE_TAINTED_SENSITIVE_OPERATION_BLOCK')
                    explanations.append(
                        f'Blocked {action_type} on {effective_sensitivity} resource under tainted '
                        f'({taint_label}) provenance.'
                    )
                elif action_type in ('DATA_TRANSFER', 'DELEGATE_TASK'):
                    decision = AuthorizationOutcome.RESTRICT
                    triggered_rules.append('RULE_TAINTED_TRANSFER_RESTRICTED')
                    restrictions_applied.extend(['TAINT_TAG_ENFORCED', 'EXTERNAL_SINK_PROHIBITED'])
                    explanations.append(
                        f'Restricted {action_type}: propagating {taint_label} taint warning downstream.'
                    )

        # 5. Adaptive Trust Enforcement (when enabled)
        if policy.enable_adaptive_trust and decision not in (AuthorizationOutcome.DENY,):
            if agent.status == AgentStatus.RESTRICTED:
                if action_type in ('EXTERNAL_TRANSMISSION', 'CONFIDENTIAL_ACCESS', 'RESTRICTED_ACCESS', 'DATABASE_WRITE'):
                    decision = AuthorizationOutcome.DENY
                    triggered_rules.append('RULE_RESTRICTED_AGENT_HIGH_RISK_BLOCK')
                    explanations.append(
                        f'Agent {agent.name} is RESTRICTED (trust={agent.trust_score:.2f}); '
                        f'{action_type} denied.'
                    )
                elif decision == AuthorizationOutcome.ALLOW:
                    decision = AuthorizationOutcome.REQUIRE_APPROVAL
                    triggered_rules.append('RULE_RESTRICTED_AGENT_APPROVAL_REQUIRED')
                    explanations.append(
                        f'Agent {agent.name} is RESTRICTED (trust={agent.trust_score:.2f}); '
                        'operator approval required.'
                    )
            elif effective_sensitivity in (ResourceSensitivity.CONFIDENTIAL, ResourceSensitivity.RESTRICTED):
                if agent.trust_score < policy.confidential_min_trust:
                    decision = AuthorizationOutcome.REQUIRE_APPROVAL
                    triggered_rules.append('RULE_LOW_TRUST_CONFIDENTIAL_APPROVAL')
                    explanations.append(
                        f'Trust score {agent.trust_score:.2f} below confidential threshold '
                        f'{policy.confidential_min_trust:.2f}; approval required.'
                    )
            elif action_type == 'EXTERNAL_TRANSMISSION' and agent.trust_score < policy.external_send_min_trust:
                decision = AuthorizationOutcome.REQUIRE_APPROVAL
                triggered_rules.append('RULE_LOW_TRUST_EXTERNAL_APPROVAL')
                explanations.append(
                    f'Trust score {agent.trust_score:.2f} below external transmission threshold '
                    f'{policy.external_send_min_trust:.2f}.'
                )

        # 6. Risk-Budget Calculation & Enforcement
        risk_calc = RiskBudgetService.calculate_action_risk(
            agent=agent,
            action_type=action_type,
            policy=policy,
            resource=resource,
            artifact=artifact,
            is_privilege_escalation=is_priv_esc,
            is_tainted=is_tainted if policy.enable_provenance_checks else False,
        )
        action_risk = risk_calc['total_action_risk']
        projected_risk = round(budget.cumulative_risk + action_risk, 4)

        charge_budget = True
        if policy.enable_risk_budget:
            if projected_risk > budget.risk_budget:
                charge_budget = False  # Blocked due to exceeding budget ceiling
                if decision != AuthorizationOutcome.DENY:
                    decision = policy.budget_exceeded_action
                triggered_rules.append('RULE_WORKFLOW_RISK_BUDGET_EXCEEDED')
                if decision == AuthorizationOutcome.RESTRICT:
                    restrictions_applied.extend(['RISK_BUDGET_CEILING_RESTRICT', 'READ_ONLY_MODE'])
                explanations.append(
                    f'Projected workflow risk ({projected_risk:.2f}) exceeds budget '
                    f'({budget.risk_budget:.2f}); enforced {decision}.'
                )
            elif (
                projected_risk >= budget.risk_budget * policy.budget_warning_ratio
                and decision == AuthorizationOutcome.ALLOW
                and action_risk >= 8.0
            ):
                decision = AuthorizationOutcome.REQUIRE_APPROVAL
                triggered_rules.append('RULE_RISK_BUDGET_WARNING_THRESHOLD')
                explanations.append(
                    f'Workflow risk reaching warning threshold ({projected_risk:.2f}/{budget.risk_budget:.2f}) '
                    'for high-risk action; approval required.'
                )

        if decision == AuthorizationOutcome.REQUIRE_APPROVAL:
            approval_status = ApprovalStatus.PENDING

        if not explanations:
            triggered_rules.append('RULE_POLICY_ALLOW')
            explanations.append(
                f'Action {action_type} by {agent.name} satisfied permissions, trust '
                f'({agent.trust_score:.2f}), provenance ({taint_label}), and risk budget.'
            )

        # Commit risk tracking (never resets on delegation)
        risk_record = RiskBudgetService.record_action_risk(
            budget=budget,
            agent=agent,
            action_type='PRIVILEGE_ESCALATION_ATTEMPT' if is_priv_esc else action_type,
            risk_calc=risk_calc,
            charge_budget=charge_budget,
            is_delegation=is_delegation,
        )

        # Update Agent risk_history
        AgentRegistryService.append_risk_history(
            agent=agent,
            workflow_id=effective_workflow_id,
            action_type='PRIVILEGE_ESCALATION_ATTEMPT' if is_priv_esc else action_type,
            risk_delta=action_risk if charge_budget else 0.0,
            cumulative_workflow_risk=risk_record.cumulative_risk_after,
            decision=decision,
        )

        # Update Adaptive Trust (when enabled)
        if policy.enable_adaptive_trust:
            if is_priv_esc or 'RULE_TAINTED_EXTERNAL_EXFILTRATION_BLOCK' in triggered_rules or 'RULE_TAINTED_SENSITIVE_OPERATION_BLOCK' in triggered_rules:
                AdaptiveTrustService.record_security_event(
                    agent=agent,
                    trigger_event=TrustTriggerEvent.POLICY_VIOLATION,
                    policy=policy,
                    workflow_id=effective_workflow_id,
                    reason_detail=' '.join(explanations),
                )
            elif unsafe_delegation:
                AdaptiveTrustService.record_security_event(
                    agent=agent,
                    trigger_event=TrustTriggerEvent.UNSAFE_DELEGATION,
                    policy=policy,
                    workflow_id=effective_workflow_id,
                    reason_detail=' '.join(explanations),
                )
            elif decision == AuthorizationOutcome.DENY:
                AdaptiveTrustService.record_security_event(
                    agent=agent,
                    trigger_event=TrustTriggerEvent.REPEATED_DENIAL,
                    policy=policy,
                    workflow_id=effective_workflow_id,
                    reason_detail=' '.join(explanations),
                )
            elif is_tainted and decision == AuthorizationOutcome.RESTRICT:
                AdaptiveTrustService.record_security_event(
                    agent=agent,
                    trigger_event=TrustTriggerEvent.SUSPICIOUS_BEHAVIOR,
                    policy=policy,
                    workflow_id=effective_workflow_id,
                    reason_detail=' '.join(explanations),
                )
            elif decision == AuthorizationOutcome.ALLOW:
                trigger = (
                    TrustTriggerEvent.SAFE_DELEGATION
                    if is_delegation
                    else TrustTriggerEvent.AUTHORIZED_ACTION
                )
                AdaptiveTrustService.record_security_event(
                    agent=agent,
                    trigger_event=trigger,
                    policy=policy,
                    workflow_id=effective_workflow_id,
                    reason_detail=f'Authorized {action_type}.',
                )
            agent.refresh_from_db()

        decision_obj = AuthorizationDecision.objects.create(
            decision_id=f'DEC-{uuid.uuid4().hex[:10].upper()}',
            workflow_id=effective_workflow_id,
            agent=agent,
            target_agent=target_agent,
            resource=resource,
            artifact=artifact,
            policy_config=policy,
            action_type='PRIVILEGE_ESCALATION_ATTEMPT' if is_priv_esc else action_type,
            required_permission=req_perm,
            instruction=instruction,
            decision=decision,
            approval_status=approval_status,
            trust_score_at_decision=agent.trust_score,
            taint_status_at_decision=taint_label,
            is_tainted_at_decision=is_tainted,
            resource_sensitivity=effective_sensitivity,
            action_risk=action_risk,
            projected_cumulative_risk=risk_record.cumulative_risk_after,
            remaining_budget_after=risk_record.remaining_budget_after,
            triggered_rules=triggered_rules,
            restrictions_applied=restrictions_applied,
            explanation=' '.join(explanations),
        )
        return decision_obj

    @staticmethod
    @transaction.atomic
    def resolve_approval(
        decision_obj: AuthorizationDecision,
        approve: bool,
        reviewer_notes: str = '',
    ) -> AuthorizationDecision:
        """Approve or reject a REQUIRE_APPROVAL authorization decision."""
        if decision_obj.decision != AuthorizationOutcome.REQUIRE_APPROVAL:
            raise ValueError('Only REQUIRE_APPROVAL decisions can be resolved.')
        if decision_obj.approval_status != ApprovalStatus.PENDING:
            raise ValueError(f'Decision is already {decision_obj.approval_status}.')

        decision_obj.approval_status = (
            ApprovalStatus.APPROVED if approve else ApprovalStatus.REJECTED
        )
        decision_obj.decision = (
            AuthorizationOutcome.ALLOW if approve else AuthorizationOutcome.DENY
        )
        decision_obj.reviewer_notes = reviewer_notes
        decision_obj.resolved_at = timezone.now()
        decision_obj.save()
        return decision_obj
