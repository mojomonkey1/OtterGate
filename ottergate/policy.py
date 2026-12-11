"""The policy file: approved purposes, the tools each may use, and why.

The policy is OtterGate's trusted layer, so loading it is strict on purpose.
Anything unexpected is an error, and an error means OtterGate doesn't start.
That's what "fail closed" means here: no valid policy, no tool calls.

Strictness rules, each closing a real way a policy can silently go wrong:
- `yaml.safe_load`-style parsing only: no Python objects built from YAML.
- No anchors or aliases. They enable "billion laughs" memory bombs, and they
  make a reviewer read one thing while the parser sees another.
- No duplicate keys. Plain YAML keeps the last one silently, so a second
  `refund_request:` block could quietly replace the approved one.
- No unknown fields. A typo like `alowed_tools` must fail, not be ignored.
- Size limit, and the file must not be writable by other users.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
import sys
from enum import Enum
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

MAX_POLICY_BYTES = 256 * 1024
NAME_PATTERN = r"^[a-z][a-z0-9_]{0,63}$"


class PolicyError(Exception):
    """The policy file is missing, unsafe, or invalid. OtterGate must not start."""


class Principle(str, Enum):
    """Which privacy principle an obligation enforces. Decides which citations a decision carries."""

    PURPOSE_LIMITATION = "purpose_limitation"
    DATA_MINIMIZATION = "data_minimization"


class Obligation(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    id: str = Field(pattern=r"^[a-z0-9][a-z0-9_.-]{0,63}$")
    cite: str = Field(min_length=1, max_length=200)
    principle: Principle

    @field_validator("principle", mode="before")
    @classmethod
    def _principle_from_text(cls, value):
        # strict mode won't turn the YAML string into the enum on its own.
        return Principle(value) if isinstance(value, str) else value


FIELD_PATTERN = r"^[a-z][a-z0-9_]{0,63}$"
FIELD_PATH_PATTERN = r"^[a-z][a-z0-9_]{0,63}(?:\.[a-z][a-z0-9_]{0,63}){0,4}$"
"""A field, or a nested field written with dots, e.g. `items.sku`."""


class SubjectCheck(BaseModel):
    """How one tool proves a call is about the session's customer.

    - `argument`: this argument must equal the customer's ID before the call is forwarded.
    - `requires_verified`: this argument must be an ID already seen in a verified
      result this session (for example, an order_id from this customer's order).
      Use this for tools that change things, so a wrong ID never reaches them.
    - `result_must_match`: the result's subject field must equal the customer's ID,
      or the result is withheld. Only safe for read-only tools, because the tool
      has already run by the time the result is checked.
    - `verifies`: IDs in a matching result that become usable with `requires_verified`.
    """

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    argument: str | None = Field(default=None, pattern=FIELD_PATTERN)
    requires_verified: str | None = Field(default=None, pattern=FIELD_PATTERN)
    result_must_match: bool = False
    verifies: tuple[str, ...] = ()

    @field_validator("verifies", mode="before")
    @classmethod
    def _verifies_to_tuple(cls, value):
        return tuple(value) if isinstance(value, list) else value

    @model_validator(mode="after")
    def _has_a_check(self) -> "SubjectCheck":
        if not (self.argument or self.requires_verified or self.result_must_match):
            raise ValueError("a subject check needs argument, requires_verified or result_must_match")
        if self.verifies and not self.result_must_match:
            raise ValueError("verifies only works with result_must_match")
        bad = [f for f in self.verifies if not re.fullmatch(FIELD_PATTERN, f)]
        if bad:
            raise ValueError(f"verifies must list field names: {bad}")
        return self


class SubjectBinding(BaseModel):
    """Locks a session to one data subject (for example, one customer)."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    field: str = Field(pattern=FIELD_PATTERN)
    tools: dict[str, SubjectCheck] = Field(min_length=1)


class Limits(BaseModel):
    """Per-session limits. Defaults apply even when a purpose doesn't set them,
    so no session is unlimited or never-ending."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    max_calls_per_session: int = Field(default=200, ge=1, le=100_000)
    """Every call attempt counts, allowed or blocked: a runaway or hijacked agent stops here."""
    max_session_minutes: int = Field(default=60, ge=1, le=24 * 60)
    """After this, every call is refused; the operator starts a new session."""
    max_calls_per_tool: dict[str, int] = Field(default_factory=dict)
    """Per tool, how many calls may go through in one session (e.g. one refund)."""
    tool_timeout_seconds: int = Field(default=30, ge=1, le=300)
    """How long one tool call may take. A slow tool gets a generic failure; a slow
    data-changing tool also ends the session and is flagged for human review."""

    @field_validator("max_calls_per_tool")
    @classmethod
    def _positive(cls, value: dict[str, int]):
        bad = [k for k, v in value.items() if not isinstance(v, int) or isinstance(v, bool) or v < 1]
        if bad:
            raise ValueError(f"max_calls_per_tool must be whole numbers of at least 1: {bad}")
        return value


class KeepNumbers(BaseModel):
    """Fields of one tool where long numbers (like tracking numbers) are not masked.

    Only the "long number" rule is lifted. Card numbers (checksum-valid), SSNs,
    emails and phone numbers are still masked inside these fields.
    """

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    fields: tuple[str, ...] = Field(min_length=1)
    reason: str = Field(min_length=20, max_length=500)

    @field_validator("fields", mode="before")
    @classmethod
    def _fields_to_tuple(cls, value):
        return tuple(value) if isinstance(value, list) else value


MAX_RECORDS_OVERRIDE = 100


class Purpose(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    description: str = Field(min_length=1, max_length=500)
    legal_basis: str = Field(min_length=1, max_length=100)
    allowed_tools: tuple[str, ...] = Field(min_length=1)
    allowed_fields: dict[str, tuple[str, ...]] = Field(default_factory=dict)
    """Per tool, the top-level result fields the agent may see. Default deny."""
    text_tools: tuple[str, ...] = ()
    """Tools whose results are plain text, not records. Passed only after masking."""
    max_records_per_call: int | None = Field(default=None, ge=1)
    record_field: str | None = Field(default=None, pattern=FIELD_PATTERN)
    """The field that marks a record, for counting against max_records_per_call.
    Defaults to the subject field when the purpose is locked to one customer."""
    subject: SubjectBinding | None = None
    unscoped_reason: str | None = Field(default=None, min_length=20, max_length=500)
    """Required when there's no `subject`: a written reason this purpose may read
    any customer's records, so that's always a reviewed decision, never an omission."""
    allowed_operators: tuple[str, ...] | None = None
    """If set, only these OS accounts may start a session for this purpose."""
    changes_data: tuple[str, ...] = ()
    """Tools that change something (a refund, an update). A timeout or lost
    connection on one of these leaves the outcome unknown: the session ends and
    the call is flagged for human review. In customer-locked purposes, each must
    use `requires_verified`, so it can only act on a record already checked."""
    keep_numbers: dict[str, KeepNumbers] = Field(default_factory=dict)
    """Per tool, fields where long numbers pass unmasked, with a written reason."""
    max_records_per_tool: dict[str, int] = Field(default_factory=dict)
    """Per tool, a record limit that replaces max_records_per_call (up to 100).
    Only in customer-locked purposes, on tools that check every result belongs
    to the customer (result_must_match)."""
    limits: Limits = Field(default_factory=Limits)
    obligations: tuple[Obligation, ...] = Field(min_length=1)

    @field_validator("allowed_operators", mode="before")
    @classmethod
    def _operators_to_tuple(cls, value):
        return tuple(value) if isinstance(value, list) else value

    @field_validator("changes_data", mode="before")
    @classmethod
    def _changes_to_tuple(cls, value):
        return tuple(value) if isinstance(value, list) else value

    @field_validator("allowed_tools", mode="before")
    @classmethod
    def _list_to_tuple(cls, value):
        return tuple(value) if isinstance(value, list) else value

    @field_validator("allowed_fields", mode="before")
    @classmethod
    def _field_lists_to_tuples(cls, value):
        if isinstance(value, dict):
            return {k: tuple(v) if isinstance(v, list) else v for k, v in value.items()}
        return value

    @field_validator("text_tools", mode="before")
    @classmethod
    def _text_tools_to_tuple(cls, value):
        return tuple(value) if isinstance(value, list) else value

    @field_validator("obligations", mode="before")
    @classmethod
    def _obligations_to_tuple(cls, value):
        return tuple(value) if isinstance(value, list) else value

    @model_validator(mode="after")
    def _consistent(self) -> "Purpose":
        if len(set(self.allowed_tools)) != len(self.allowed_tools):
            raise ValueError("allowed_tools lists a tool more than once")
        stray = (set(self.allowed_fields) | set(self.text_tools)) - set(self.allowed_tools)
        if stray:
            raise ValueError(f"allowed_fields or text_tools name tools not in allowed_tools: {sorted(stray)}")
        # Default deny for data: every allowed tool must say what the agent may see.
        both = set(self.allowed_fields) & set(self.text_tools)
        if both:
            raise ValueError(f"tools can't be in both allowed_fields and text_tools: {sorted(both)}")
        unlisted = set(self.allowed_tools) - set(self.allowed_fields) - set(self.text_tools)
        if unlisted:
            raise ValueError(f"allowed_fields has no entry for allowed tools: {sorted(unlisted)}")
        for tool, fields in self.allowed_fields.items():
            if len(set(fields)) != len(fields):
                raise ValueError(f"allowed_fields for {tool} lists a field more than once")
            bad = [f for f in fields if not re.fullmatch(FIELD_PATH_PATTERN, f)]
            if bad:
                raise ValueError(f"allowed_fields for {tool} has invalid field names: {bad}")
        if not any(o.principle is Principle.DATA_MINIMIZATION for o in self.obligations):
            raise ValueError("every purpose needs at least one data_minimization obligation")
        if self.subject is None and self.unscoped_reason is None:
            raise ValueError("a purpose without a subject (customer lock) needs unscoped_reason explaining why "
                             "it may read any customer's records")
        if self.subject is not None and self.unscoped_reason is not None:
            raise ValueError("unscoped_reason only applies to purposes without a subject")
        stray_limits = set(self.limits.max_calls_per_tool) - set(self.allowed_tools)
        if stray_limits:
            raise ValueError(f"limits.max_calls_per_tool names tools not in allowed_tools: {sorted(stray_limits)}")
        if self.allowed_operators is not None and (
            not self.allowed_operators or len(set(self.allowed_operators)) != len(self.allowed_operators)
        ):
            raise ValueError("allowed_operators must list each account once, and at least one")
        if self.max_records_per_call is not None and self.record_field is None and self.subject is None:
            raise ValueError("max_records_per_call needs record_field (or a subject) to know what a record is")
        if not any(o.principle is Principle.PURPOSE_LIMITATION for o in self.obligations):
            raise ValueError("every purpose needs at least one purpose_limitation obligation")
        if self.subject is not None:
            # Fail closed: every allowed tool must say how it proves whose data it touches.
            unchecked = set(self.allowed_tools) - set(self.subject.tools)
            if unchecked:
                raise ValueError(f"subject.tools has no check for allowed tools: {sorted(unchecked)}")
            stray = set(self.subject.tools) - set(self.allowed_tools)
            if stray:
                raise ValueError(f"subject.tools names tools not in allowed_tools: {sorted(stray)}")
            verifiable = {f for check in self.subject.tools.values() for f in check.verifies}
            needed = {c.requires_verified for c in self.subject.tools.values() if c.requires_verified}
            if needed - verifiable:
                raise ValueError(f"requires_verified IDs that no tool verifies: {sorted(needed - verifiable)}")
        self._check_changes_data()
        self._check_keep_numbers()
        self._check_record_overrides()
        return self

    def _check_changes_data(self) -> None:
        if len(set(self.changes_data)) != len(self.changes_data):
            raise ValueError("changes_data lists a tool more than once")
        stray = set(self.changes_data) - set(self.allowed_tools)
        if stray:
            raise ValueError(f"changes_data names tools not in allowed_tools: {sorted(stray)}")
        if self.subject is not None:
            # A check after the call runs too late for a tool that changes things.
            unchecked = [t for t in self.changes_data if self.subject.tools[t].requires_verified is None]
            if unchecked:
                raise ValueError(f"data-changing tools in a customer-locked purpose need requires_verified: "
                                 f"{sorted(unchecked)}")

    def _check_keep_numbers(self) -> None:
        for tool, rule in self.keep_numbers.items():
            if tool not in self.allowed_fields:
                raise ValueError(f"keep_numbers names a tool without allowed_fields: {tool}")
            if len(set(rule.fields)) != len(rule.fields):
                raise ValueError(f"keep_numbers for {tool} lists a field more than once")
            not_allowed = [f for f in rule.fields if f not in self.allowed_fields[tool]]
            if not_allowed:
                raise ValueError(f"keep_numbers for {tool} names fields not in its allowed_fields: {not_allowed}")

    def _check_record_overrides(self) -> None:
        if not self.max_records_per_tool:
            return
        if self.subject is None:
            raise ValueError("max_records_per_tool needs a customer-locked purpose (subject)")
        for tool, limit in self.max_records_per_tool.items():
            if tool not in self.allowed_fields:
                raise ValueError(f"max_records_per_tool names a tool without allowed_fields: {tool}")
            if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= MAX_RECORDS_OVERRIDE:
                raise ValueError(f"max_records_per_tool for {tool} must be 1 to {MAX_RECORDS_OVERRIDE}")
            if not self.subject.tools[tool].result_must_match:
                raise ValueError(f"max_records_per_tool for {tool} needs result_must_match, so every record "
                                 f"is checked against the customer")

    def record_limit(self, tool: str) -> int | None:
        """How many records one call to `tool` may return, or None for no limit."""
        return self.max_records_per_tool.get(tool, self.max_records_per_call)

    @property
    def record_marker(self) -> str | None:
        """The field that marks one record, for the record limit."""
        return self.record_field or (self.subject.field if self.subject else None)

    def citations(self, principle: Principle) -> list[Obligation]:
        return [o for o in self.obligations if o.principle is principle]


class AuditSettings(BaseModel):
    """Audit log settings, owned by Privacy and Legal like the rest of the policy."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    retention_days: int = Field(default=90, ge=1, le=3650)
    """How long audit entries are kept. `ottergate prune` removes older ones."""


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    version: int = Field(ge=1, le=1)
    audit: AuditSettings = Field(default_factory=AuditSettings)
    purposes: dict[str, Purpose] = Field(min_length=1)
    sha256: str = Field(default="", exclude=True)
    """Hash of the exact bytes loaded, so the log can prove which policy was in force."""

    @field_validator("purposes")
    @classmethod
    def _purpose_names(cls, value: dict[str, Purpose]):
        bad = [name for name in value if not re.fullmatch(NAME_PATTERN, name)]
        if bad:
            raise ValueError(f"purpose names must be lowercase snake_case: {bad}")
        return value

    def purpose(self, name: str) -> Purpose:
        try:
            return self.purposes[name]
        except KeyError:
            raise PolicyError(f"purpose {name!r} is not in the policy") from None


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that refuses aliases and duplicate keys."""

    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            raise yaml.constructor.ConstructorError(None, None, "anchors and aliases are not allowed", self.peek_event().start_mark)
        event = self.peek_event()
        if getattr(event, "anchor", None):
            raise yaml.constructor.ConstructorError(None, None, "anchors and aliases are not allowed", event.start_mark)
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        seen = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            if key in seen:
                raise yaml.constructor.ConstructorError(None, None, f"duplicate key {key!r}", key_node.start_mark)
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


_StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _StrictLoader.construct_mapping)


def _writable_by_others(mode: int) -> bool:
    return bool(mode & (stat.S_IWGRP | stat.S_IWOTH))


def _check_file_access(st: os.stat_result, path: Path) -> None:
    if not stat.S_ISREG(st.st_mode):
        raise PolicyError(f"{path} is not a regular file")
    if st.st_size > MAX_POLICY_BYTES:
        raise PolicyError(f"{path} is larger than {MAX_POLICY_BYTES} bytes")
    if sys.platform == "win32":
        return
    if _writable_by_others(st.st_mode):
        raise PolicyError(f"{path} is writable by other users; run: chmod go-w {path}")
    if st.st_uid not in (os.geteuid(), 0):
        raise PolicyError(f"{path} is owned by another user; the policy must be owned by you or root")
    # Whoever can write to the folder can swap the file, so check the folders too:
    # the one named and, if it's a symlink, the one the file really lives in.
    # A sticky folder (like /tmp) is fine: others can't replace a file they don't own.
    for folder in {path.parent, Path(os.path.realpath(path)).parent}:
        mode = os.stat(folder).st_mode
        if _writable_by_others(mode) and not mode & stat.S_ISVTX:
            raise PolicyError(f"{path} is in a folder other users can write to ({folder}); run: chmod go-w {folder}")


def parse_policy(data: bytes, source: str = "<policy>") -> Policy:
    """Parse and validate policy bytes. Raises PolicyError on anything unexpected."""
    if len(data) > MAX_POLICY_BYTES:
        raise PolicyError(f"{source} is larger than {MAX_POLICY_BYTES} bytes")
    try:
        raw = yaml.load(data.decode("utf-8"), Loader=_StrictLoader)  # noqa: S506 - strict SafeLoader subclass
    except (UnicodeDecodeError, yaml.YAMLError) as err:
        raise PolicyError(f"{source} is not valid YAML: {err}") from None
    if not isinstance(raw, dict):
        raise PolicyError(f"{source} must be a mapping with 'version' and 'purposes'")
    try:
        policy = Policy.model_validate(raw)
    except ValidationError as err:
        problems = "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in err.errors())
        raise PolicyError(f"{source} is invalid: {problems}") from None
    return policy.model_copy(update={"sha256": hashlib.sha256(data).hexdigest()})


def load_policy(path: str | os.PathLike) -> Policy:
    """Load the policy file. Access is checked on the open file itself, so the
    file can't be swapped between the check and the read."""
    path = Path(path)
    try:
        # O_NONBLOCK: a named pipe planted at the policy path can't make the
        # open hang; the file-type check right after refuses it.
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, "rb") as f:
            _check_file_access(os.fstat(f.fileno()), path)
            data = f.read(MAX_POLICY_BYTES + 1)
    except FileNotFoundError:
        raise PolicyError(f"policy file not found: {path}") from None
    except IsADirectoryError:
        raise PolicyError(f"{path} is not a regular file") from None
    except OSError as err:
        raise PolicyError(f"cannot read policy file {path}: {err.strerror}") from None
    return parse_policy(data, str(path))
