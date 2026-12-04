"""Admin registration for agents app."""
from django.contrib import admin

from .models import Agent, AgentCommunication, SyntheticResource


@admin.register(Agent)
class AgentAdmin(admin.ModelAdmin):
    list_display = ('agent_id', 'name', 'role', 'trust_score', 'status', 'delegation_depth', 'max_delegation_depth')
    list_filter = ('role', 'status', 'can_delegate')
    search_fields = ('agent_id', 'name')


@admin.register(SyntheticResource)
class SyntheticResourceAdmin(admin.ModelAdmin):
    list_display = ('resource_id', 'name', 'resource_type', 'sensitivity', 'default_trust_label', 'contains_malicious_payload')
    list_filter = ('resource_type', 'sensitivity', 'default_trust_label', 'contains_malicious_payload')
    search_fields = ('resource_id', 'name')


@admin.register(AgentCommunication)
class AgentCommunicationAdmin(admin.ModelAdmin):
    list_display = ('workflow_id', 'sender', 'recipient', 'message_type', 'delegation_depth', 'created_at')
    list_filter = ('message_type',)
