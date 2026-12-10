"""OtterGate: a privacy gateway for AI agents."""

from ottergate._version import __version__
from ottergate.audit import AuditLog
from ottergate.gateway import build_gateway
from ottergate.policy import Policy, PolicyError, load_policy, parse_policy

__all__ = ["AuditLog", "Policy", "PolicyError", "build_gateway", "load_policy", "parse_policy", "__version__"]
