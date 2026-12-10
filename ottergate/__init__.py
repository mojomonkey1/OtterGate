"""OtterGate: a privacy gateway for AI agents."""

from ottergate.audit import AuditLog
from ottergate.gateway import build_gateway

__all__ = ["AuditLog", "build_gateway"]
__version__ = "0.1.0"
