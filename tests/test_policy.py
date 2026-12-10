"""Milestone 2: the policy loader accepts only a valid, safe policy."""

import os
import sys

import pytest

from ottergate.policy import Principle, PolicyError, load_policy, parse_policy

from conftest import ACME_POLICY

VALID = b"""
version: 1
purposes:
  refund_request:
    description: Refund an order
    legal_basis: contract
    unscoped_reason: Test purpose that only reads synthetic demo data.
    allowed_tools: [get_order, issue_refund]
    allowed_fields:
      get_order: [order_id, total]
      issue_refund: [refund_id, status]
    max_records_per_call: 1
    record_field: order_id
    obligations:
      - id: gdpr-5-1-b
        cite: "GDPR Art. 5(1)(b), purpose limitation"
        principle: purpose_limitation
      - id: gdpr-5-1-c
        cite: "GDPR Art. 5(1)(c), data minimisation"
        principle: data_minimization
"""


def test_the_shipped_acme_policy_is_valid():
    policy = load_policy(ACME_POLICY)
    refund = policy.purpose("refund_request")
    assert "export_customers" not in refund.allowed_tools
    assert "get_purchase_history" not in refund.allowed_tools
    assert [o.id for o in refund.citations(Principle.PURPOSE_LIMITATION)] == ["gdpr-5-1-b", "ccpa-1798-100-c"]


def test_policy_hash_identifies_the_exact_bytes():
    assert parse_policy(VALID).sha256 == parse_policy(VALID).sha256
    assert parse_policy(VALID).sha256 != parse_policy(VALID + b"\n# reviewed\n").sha256


def test_unknown_purpose_is_refused():
    with pytest.raises(PolicyError, match="not in the policy"):
        parse_policy(VALID).purpose("admin")


def test_policy_objects_cannot_be_changed_after_loading():
    policy = parse_policy(VALID)
    with pytest.raises(Exception):
        policy.purposes["refund_request"].allowed_tools = ("export_customers",)


# Every way a policy file can be wrong must stop OtterGate from starting.

@pytest.mark.parametrize("change, problem", [
    ((b"allowed_tools:", b"alowed_tools:"), "typo in a field name"),
    ((b"version: 1", b"version: 2"), "unsupported version"),
    ((b"max_records_per_call: 1", b"max_records_per_call: 0"), "record limit below 1"),
    ((b"max_records_per_call: 1", b'max_records_per_call: "1"'), "number written as text"),
    ((b"[get_order, issue_refund]", b"[]"), "no tools"),
    ((b"[get_order, issue_refund]", b"[get_order, get_order]"), "duplicate tool"),
    ((b"get_order: [order_id, total]", b"get_customer: [name]"), "fields for a tool the purpose can't use"),
    ((b"principle: purpose_limitation", b"principle: vibes"), "unknown principle"),
    ((b"principle: purpose_limitation", b"principle: data_minimization"), "no purpose_limitation citation"),
    ((b"principle: data_minimization", b"principle: purpose_limitation"), "no data_minimization citation"),
    ((b"      issue_refund: [refund_id, status]\n", b""), "allowed tool with no field list"),
    ((b"get_order: [order_id, total]", b"get_order: [order_id, order_id]"), "duplicate field"),
    ((b"get_order: [order_id, total]", b"get_order: [order_id, Total-Due]"), "invalid field name"),
    ((b"    record_field: order_id\n", b""), "record limit with nothing to count"),
    ((b"    record_field: order_id\n", b"    record_field: order_id\n    text_tools: [get_order]\n"), "tool in both field list and text tools"),
    ((b"refund_request:", b"Refund Request:"), "purpose name not snake_case"),
    ((b"max_records_per_call: 1", b"max_records_per_call: 1\n    allowed_tool: [export_customers]"), "extra field beside valid ones"),
    ((b"version: 1", b"version: 1\nadmin_override: true"), "extra top-level field"),
    ((b"principle: purpose_limitation", b"principle: purpose_limitation\n        waived: true"), "extra obligation field"),
])
def test_invalid_policies_are_refused(change, problem):
    with pytest.raises(PolicyError):
        parse_policy(VALID.replace(*change))


def test_empty_or_non_mapping_policies_are_refused():
    for data in (b"", b"just a string", b"- a\n- list\n"):
        with pytest.raises(PolicyError):
            parse_policy(data)


def test_duplicate_keys_are_refused_not_silently_overwritten():
    sneaky = VALID + b"""  refund_request:
    description: Same name, wider access
    legal_basis: contract
    unscoped_reason: Test purpose that only reads synthetic demo data.
    allowed_tools: [export_customers]
    text_tools: [export_customers]
    obligations:
      - id: x
        cite: x
        principle: purpose_limitation
"""
    with pytest.raises(PolicyError, match="duplicate key"):
        parse_policy(sneaky)


def test_yaml_aliases_are_refused():
    alias_bomb = b"""
version: 1
a: &a ["x", "x", "x", "x", "x", "x", "x", "x", "x"]
b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a]
c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b]
purposes: {}
"""
    with pytest.raises(PolicyError, match="anchors and aliases"):
        parse_policy(alias_bomb)


def test_python_object_tags_are_refused():
    with pytest.raises(PolicyError):
        parse_policy(b"version: !!python/object/apply:os.system ['echo pwned']\npurposes: {}\n")


def test_oversized_policy_is_refused():
    with pytest.raises(PolicyError, match="larger than"):
        parse_policy(VALID + b"#" * 300_000)


def test_missing_policy_file_is_refused(tmp_path):
    with pytest.raises(PolicyError, match="not found"):
        load_policy(tmp_path / "nope.yaml")


def test_directory_is_refused(tmp_path):
    with pytest.raises(PolicyError, match="not a regular file"):
        load_policy(tmp_path)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
def test_policy_writable_by_others_is_refused(tmp_path):
    path = tmp_path / "policy.yaml"
    path.write_bytes(VALID)
    os.chmod(path, 0o666)
    with pytest.raises(PolicyError, match="writable by other users"):
        load_policy(path)
    os.chmod(path, 0o644)
    assert load_policy(path).purpose("refund_request")


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
def test_policy_in_a_folder_others_can_write_to_is_refused(tmp_path):
    shared = tmp_path / "shared"
    shared.mkdir()
    path = shared / "policy.yaml"
    path.write_bytes(VALID)
    os.chmod(path, 0o644)
    os.chmod(shared, 0o777)
    with pytest.raises(PolicyError, match="folder other users can write to"):
        load_policy(path)
    os.chmod(shared, 0o1777)  # sticky, like /tmp: others can't replace our file
    assert load_policy(path).purpose("refund_request")


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
def test_symlinked_policy_is_checked_where_it_really_lives(tmp_path):
    shared = tmp_path / "shared"
    shared.mkdir()
    real = shared / "policy.yaml"
    real.write_bytes(VALID)
    os.chmod(real, 0o644)
    os.chmod(shared, 0o777)
    safe = tmp_path / "safe"
    safe.mkdir()
    link = safe / "policy.yaml"
    link.symlink_to(real)
    with pytest.raises(PolicyError, match="folder other users can write to"):
        load_policy(link)
