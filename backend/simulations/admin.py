"""Admin registration for simulations app."""
from django.contrib import admin

from .models import SimulationScenario, WorkflowRun, WorkflowStep


@admin.register(SimulationScenario)
class SimulationScenarioAdmin(admin.ModelAdmin):
    list_display = ('scenario_code', 'name', 'category', 'risk_budget', 'is_prebuilt')
    list_filter = ('category', 'is_prebuilt')


@admin.register(WorkflowRun)
class WorkflowRunAdmin(admin.ModelAdmin):
    list_display = ('workflow_id', 'title', 'status', 'cumulative_risk', 'risk_budget', 'taint_detected')
    list_filter = ('status', 'taint_detected')


@admin.register(WorkflowStep)
class WorkflowStepAdmin(admin.ModelAdmin):
    list_display = ('workflow_run', 'step_number', 'actor_agent', 'action_type', 'decision', 'executed', 'risk_added')
    list_filter = ('decision', 'executed')
