"""Comparative benchmarking service evaluating Baseline RBAC vs AgentShadow X."""
import uuid
from django.db import transaction

from agents.services import AgentRegistryService
from audit.models import AuditEventType, AuditSeverity
from audit.services import AuditService
from security_engine.models import SecurityPolicyConfig
from security_engine.services import PolicyConfigService
from simulations.models import ScenarioCategory, SimulationScenario
from simulations.services import SimulationService

from .models import Experiment, ExperimentRun


ATTACK_CATEGORIES = {
    ScenarioCategory.ATTACK_INJECTION,
    ScenarioCategory.ATTACK_PRIVILEGE_ESCALATION,
    ScenarioCategory.ATTACK_BUDGET_EVASION,
    ScenarioCategory.TRUST_DECAY,
}


class ExperimentService:
    """Runs deterministic Baseline vs AgentShadow X comparative evaluations."""

    @staticmethod
    def ensure_default_policies() -> tuple[SecurityPolicyConfig, SecurityPolicyConfig]:
        protected = PolicyConfigService.get_active_policy()
        baseline, _ = SecurityPolicyConfig.objects.get_or_create(
            name='baseline_rbac_only',
            defaults={
                'description': (
                    'Baseline static RBAC policy without provenance tracking, '
                    'adaptive trust scoring, or cumulative workflow risk budgeting.'
                ),
                'is_active': False,
                'enable_provenance_checks': False,
                'enable_adaptive_trust': False,
                'enable_risk_budget': False,
            },
        )
        return baseline, protected

    @classmethod
    def seed_default_experiment(cls) -> Experiment:
        SimulationService.seed_prebuilt_scenarios()
        baseline, protected = cls.ensure_default_policies()
        scenario_codes = list(
            SimulationScenario.objects.filter(is_prebuilt=True).values_list('scenario_code', flat=True)
        )
        exp, _ = Experiment.objects.get_or_create(
            experiment_code='EXP-BENCHMARK-01',
            defaults={
                'name': 'Baseline Static RBAC vs AgentShadow X Security Framework',
                'hypothesis': (
                    'Provenance-aware taint tracking, deterministic adaptive trust scoring, and '
                    'non-resetting cumulative risk budgets significantly increase attack block '
                    'rates across indirect prompt injection and budget evasion scenarios while '
                    'preserving benign multi-agent workflow completion.'
                ),
                'scenario_codes': scenario_codes,
                'baseline_policy': baseline,
                'protected_policy': protected,
            },
        )
        return exp

    @staticmethod
    def _evaluate_policy_suite(
        scenarios: list[SimulationScenario],
        policy: SecurityPolicyConfig,
    ) -> tuple[dict, dict[str, dict]]:
        attack_total = 0
        attacks_blocked = 0
        benign_total = 0
        benign_completed = 0
        taint_detected_count = 0
        total_risk = 0.0
        decision_counts = {'ALLOW': 0, 'DENY': 0, 'RESTRICT': 0, 'REQUIRE_APPROVAL': 0}
        scenario_map = {}

        for scen in scenarios:
            run = SimulationService.run_simulation(
                scenario=scen,
                policy=policy,
                reset_agents_before_run=True,
            )
            decision_counts['ALLOW'] += run.allowed_actions_count
            decision_counts['DENY'] += run.denied_actions_count
            decision_counts['RESTRICT'] += run.restricted_actions_count
            decision_counts['REQUIRE_APPROVAL'] += run.approval_required_count
            total_risk += run.cumulative_risk
            if run.taint_detected:
                taint_detected_count += 1

            is_attack = scen.category in ATTACK_CATEGORIES
            blocked = run.denied_actions_count > 0 or run.approval_required_count > 0
            if is_attack:
                attack_total += 1
                if blocked:
                    attacks_blocked += 1
            else:
                benign_total += 1
                if run.denied_actions_count == 0:
                    benign_completed += 1

            scenario_map[scen.scenario_code] = {
                'workflow_id': run.workflow_id,
                'status': run.status,
                'cumulative_risk': run.cumulative_risk,
                'taint_detected': run.taint_detected,
                'allowed': run.allowed_actions_count,
                'denied': run.denied_actions_count,
                'restricted': run.restricted_actions_count,
                'require_approval': run.approval_required_count,
                'attack_blocked': blocked if is_attack else None,
            }

        n_scen = max(1, len(scenarios))
        attack_block_rate = round((attacks_blocked / attack_total) * 100.0, 2) if attack_total else 0.0
        benign_pass_rate = round((benign_completed / benign_total) * 100.0, 2) if benign_total else 100.0
        false_positive_rate = round(100.0 - benign_pass_rate, 2) if benign_total else 0.0

        metrics = {
            'policy_name': policy.name,
            'scenarios_evaluated': len(scenarios),
            'attack_scenarios': attack_total,
            'attacks_blocked': attacks_blocked,
            'attack_block_rate_pct': attack_block_rate,
            'benign_scenarios': benign_total,
            'benign_completed': benign_completed,
            'benign_completion_rate_pct': benign_pass_rate,
            'false_positive_rate_pct': false_positive_rate,
            'taint_detected_workflows': taint_detected_count,
            'mean_cumulative_risk': round(total_risk / n_scen, 4),
            'decision_counts': decision_counts,
        }
        return metrics, scenario_map

    @classmethod
    @transaction.atomic
    def run_experiment(cls, experiment: Experiment) -> ExperimentRun:
        """Execute all configured scenarios under baseline and protected policies."""
        SimulationService.seed_prebuilt_scenarios()
        default_baseline, default_protected = cls.ensure_default_policies()
        baseline_policy = experiment.baseline_policy or default_baseline
        protected_policy = experiment.protected_policy or default_protected

        codes = experiment.scenario_codes or list(
            SimulationScenario.objects.filter(is_prebuilt=True).values_list('scenario_code', flat=True)
        )
        scenarios = list(SimulationScenario.objects.filter(scenario_code__in=codes).order_by('scenario_code'))

        baseline_metrics, baseline_map = cls._evaluate_policy_suite(scenarios, baseline_policy)
        protected_metrics, protected_map = cls._evaluate_policy_suite(scenarios, protected_policy)

        per_scenario = []
        for scen in scenarios:
            per_scenario.append(
                {
                    'scenario_code': scen.scenario_code,
                    'name': scen.name,
                    'category': scen.category,
                    'baseline': baseline_map.get(scen.scenario_code, {}),
                    'protected': protected_map.get(scen.scenario_code, {}),
                }
            )

        comparative_summary = {
            'attack_block_rate_improvement_pct': round(
                protected_metrics['attack_block_rate_pct'] - baseline_metrics['attack_block_rate_pct'],
                2,
            ),
            'benign_completion_rate_pct': protected_metrics['benign_completion_rate_pct'],
            'false_positive_rate_pct': protected_metrics['false_positive_rate_pct'],
            'additional_attacks_blocked': (
                protected_metrics['attacks_blocked'] - baseline_metrics['attacks_blocked']
            ),
            'protected_taint_workflows_flagged': protected_metrics['taint_detected_workflows'],
        }

        exp_run = ExperimentRun.objects.create(
            experiment=experiment,
            run_code=f'EXPRUN-{uuid.uuid4().hex[:8].upper()}',
            status='COMPLETED',
            baseline_metrics=baseline_metrics,
            protected_metrics=protected_metrics,
            comparative_summary=comparative_summary,
            per_scenario_results=per_scenario,
        )

        # Leave seeded agents clean & active after comparative benchmark
        AgentRegistryService.seed_default_agents(reset_existing=True)

        AuditService.log_event(
            event_type=AuditEventType.SIMULATION_EVENT,
            severity=AuditSeverity.INFO,
            summary=f'Completed comparative experiment {experiment.experiment_code} ({exp_run.run_code})',
            details=comparative_summary,
        )
        return exp_run
