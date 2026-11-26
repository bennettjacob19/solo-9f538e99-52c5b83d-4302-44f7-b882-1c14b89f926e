"""Compatibility alias for :class:`app.registry.ReceiverService`."""
from .registry import ReceiverService, SaveError  # noqa: F401

ReceiverRegistry = ReceiverService
MemberService = ReceiverService
MemberRegistry = ReceiverService
Registry = ReceiverService
