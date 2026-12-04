"""Admin registration for experiments app."""
from django.contrib import admin

from .models import Experiment, ExperimentRun


@admin.register(Experiment)
class ExperimentAdmin(admin.ModelAdmin):
    list_display = ('experiment_code', 'name', 'baseline_policy', 'protected_policy', 'created_at')


@admin.register(ExperimentRun)
class ExperimentRunAdmin(admin.ModelAdmin):
    list_display = ('run_code', 'experiment', 'status', 'executed_at')
