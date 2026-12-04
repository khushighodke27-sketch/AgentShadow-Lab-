"""Management command to seed agents, synthetic resources, policies, scenarios, and default experiment."""
from django.core.management.base import BaseCommand

from experiments.services import ExperimentService
from simulations.services import SimulationService


class Command(BaseCommand):
    help = 'Seed AgentShadow X default agents, synthetic resources, policies, scenarios, and experiments.'

    def add_arguments(self, parser):
        parser.add_argument(
            '--reset',
            action='store_true',
            help='Reset existing seeded agents, resources, and scenarios to default values.',
        )

    def handle(self, *args, **options):
        reset = options['reset']
        scenarios = SimulationService.seed_prebuilt_scenarios(reset_existing=reset)
        experiment = ExperimentService.seed_default_experiment()
        self.stdout.write(
            self.style.SUCCESS(
                f'Seeded {len(scenarios)} scenarios and experiment {experiment.experiment_code}.'
            )
        )
