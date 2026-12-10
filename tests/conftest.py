"""Shared test helpers."""

from pathlib import Path

import pytest

from ottergate.policy import Policy, load_policy, parse_policy

ACME_POLICY = Path(__file__).resolve().parent.parent / "policies" / "acme.yaml"


@pytest.fixture
def anyio_backend():
    return "asyncio"


def policy_allowing(*tools: str, purpose: str = "testing") -> Policy:
    """A one-purpose policy that allows exactly `tools`, as plain-text tools.

    Plain-text tools pass whole results through (after masking), which suits
    tests about plumbing and logging rather than field minimization.
    """
    tool_list = ", ".join(tools)
    return parse_policy(f"""
version: 1
purposes:
  {purpose}:
    description: Test purpose
    legal_basis: test
    unscoped_reason: Test purpose that only reads synthetic demo data.
    allowed_tools: [{tool_list}]
    text_tools: [{tool_list}]
    obligations:
      - id: test-pl
        cite: "Test citation, purpose limitation"
        principle: purpose_limitation
      - id: test-dm
        cite: "Test citation, data minimisation"
        principle: data_minimization
""".encode())


ALL_ACME_TOOLS = ("get_ticket", "get_customer", "get_order", "issue_refund", "get_purchase_history", "export_customers")


@pytest.fixture
def open_policy() -> Policy:
    """Allows every Acme tool: for tests about plumbing and logging, not enforcement."""
    return policy_allowing(*ALL_ACME_TOOLS)


@pytest.fixture
def acme_policy() -> Policy:
    return load_policy(ACME_POLICY)
