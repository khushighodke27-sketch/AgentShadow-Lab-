"""Shared lookup utilities for AgentShadow X views and services."""
import uuid
from django.db.models import Q
from django.shortcuts import get_object_or_404


def is_valid_uuid(value: str) -> bool:
    """Return True if value can be parsed as a UUID."""
    try:
        uuid.UUID(str(value))
        return True
    except (ValueError, TypeError, AttributeError):
        return False


def build_identifier_query(identifier: str, code_fields: tuple[str, ...], pk_field: str = 'id') -> Q:
    """Build a Q filter matching code_fields and optionally pk_field when identifier is a UUID."""
    query = Q()
    for field in code_fields:
        query |= Q(**{field: identifier})
    if is_valid_uuid(identifier):
        query |= Q(**{pk_field: identifier})
    return query


def resolve_object_by_identifier(model_cls, identifier: str, code_fields: tuple[str, ...]):
    """Resolve a model instance by any string code field or UUID primary key."""
    query = build_identifier_query(identifier, code_fields=code_fields)
    return get_object_or_404(model_cls, query)
