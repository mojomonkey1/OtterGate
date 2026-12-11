"""Data minimization: keep only the fields a purpose allows, and mask personal
data hiding in free text.

Two rules, from the design doc:
1. Field allow-list. A result keeps only the top-level fields the purpose
   lists for that tool. Everything else is dropped before the agent sees it.
2. Free-text masking. Emails, phone numbers, card numbers and SSNs found
   inside text are replaced with a placeholder. Whole numbers sent as JSON
   numbers are checked the same way, so a card number can't slip through by
   not being a string.
   - Card numbers, other 13-19 digit numbers, and SSNs are masked everywhere,
     even when a whole field is one. No purpose in a support tool needs them.
   - An email or phone that *is* the whole value of an allowed top-level
     field (like `email`) is kept: the policy allowed that field on purpose.
     Embedded in longer text, or nested deeper, it's masked.

Design notes for reviewers:
- Every pattern uses bounded repetition, so no input can make matching slow
  (no catastrophic backtracking).
- Detection is pattern-based, as the design doc says: transparent and easy to
  test, but not a classifier. A name or street address in free text is not
  detected. The field allow-list is the main control; masking is the backstop.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any

# local@domain.tld, with every part bounded.
_EMAIL = re.compile(r"(?<![\w.%+-])[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z]{2,24}(?![\w-])")

# A run of 7 to 19 digits with common separators, optionally starting with +.
# Classified afterwards (card, SSN, phone, or left alone) by its digits.
_DIGIT_RUN = re.compile(r"(?<![\w+(])\+?\(?\d(?:[ ()./-]{0,2}\d){6,18}(?!\w)")
_SSN_SHAPE = re.compile(r"\d{3}-\d{2}-\d{4}")
_DATE_SHAPE = re.compile(
    r"\d{4}[-/]\d{2}[-/]\d{2}(?:[ T]\d{2}:\d{2}(?::\d{2})?)?"
    r"|\d{1,2}/\d{1,2}/\d{2,4}"
)

PLACEHOLDERS = {
    "email": "[email removed]",
    "phone": "[phone removed]",
    "card": "[card number removed]",
    "long_number": "[number removed]",
    "ssn": "[SSN removed]",
}

MAX_DEPTH = 64


class TooDeep(ValueError):
    """The result nests deeper than we're willing to scan. Callers withhold it."""


def _luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = unicodedata.digit(ch)
        if i % 2:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _classify_digits(text: str) -> str | None:
    """What kind of personal data a digit run is, or None if it's not one."""
    if _DATE_SHAPE.fullmatch(text):
        return None
    digits = re.sub(r"\D", "", text)
    if 13 <= len(digits) <= 19:
        # A long number could be a card with a typo, or a bank account: mask it either way.
        return "card" if _luhn_ok(digits) else "long_number"
    if _SSN_SHAPE.fullmatch(text):
        return "ssn"
    formatted = text.startswith("+") or bool(re.search(r"[ ()./-]", text))
    if (formatted and 7 <= len(digits) <= 15) or 10 <= len(digits) <= 15:
        return "phone"
    return None


def strip_invisible(text: str) -> str:
    """Remove invisible and control characters (zero-width spaces, direction
    overrides, terminal escapes). They can hide personal data from the scanner
    ("4111<zero-width>1111...") and hide instructions from a human reviewer."""
    return "".join(
        ch for ch in text
        if ch in "\n\t" or unicodedata.category(ch) not in ("Cc", "Cf", "Co", "Cs")
    )


@dataclass
class Masked:
    """Counts of what was masked, by kind. Values are never kept."""

    counts: dict[str, int] = field(default_factory=dict)

    def add(self, kind: str) -> None:
        self.counts[kind] = self.counts.get(kind, 0) + 1


def mask_text(text: str, found: Masked, keep_long_numbers: bool = False) -> str:
    """Replace emails, phone numbers, card numbers and SSNs in `text`.

    Invisible characters are stripped first, so they can't split a number or
    an email to slip past the patterns. With `keep_long_numbers` (a policy
    `keep_numbers` field), only the "long number" rule is lifted: a number that
    passes the card checksum, an SSN, an email or a phone is still masked.
    """
    text = strip_invisible(text)

    def email(match: re.Match) -> str:
        found.add("email")
        return PLACEHOLDERS["email"]

    def digits(match: re.Match) -> str:
        kind = _classify_digits(match.group(0))
        if kind is None or (kind == "long_number" and keep_long_numbers):
            return match.group(0)
        found.add(kind)
        return PLACEHOLDERS[kind]

    return _DIGIT_RUN.sub(digits, _EMAIL.sub(email, text))


def _always_masked(value: str) -> str | None:
    """If `value` as a whole is a card number or SSN, its kind; these are masked even as whole fields."""
    stripped = value.strip()
    if _DIGIT_RUN.fullmatch(stripped):
        kind = _classify_digits(stripped)
        if kind in ("card", "long_number", "ssn"):
            return kind
    return None


def _is_whole_contact(value: str) -> bool:
    """True if the value is exactly one email or one phone number and nothing else."""
    stripped = value.strip()
    if _EMAIL.fullmatch(stripped):
        return True
    return bool(_DIGIT_RUN.fullmatch(stripped)) and _classify_digits(stripped) == "phone"


def _number_as_text(value: Any) -> str | None:
    """A whole number's digits, so a card number sent as a JSON number is checked
    like one sent as text. Fractions (prices, amounts) and booleans are left alone."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return str(value)  # a huge int raises ValueError here; callers withhold the result
    if isinstance(value, float) and value.is_integer() and abs(value) < 1e19:
        return str(int(value))
    return None


def mask_value(value: Any, found: Masked, depth: int = 0, *, path: str = "",
               keep: frozenset[str] = frozenset()) -> Any:
    """Mask every string inside `value`, at any depth, keys included.

    `path` is the dotted field path of `value` (list items share their list's
    path), and `keep` the paths whose long numbers are exempt. Keys are always
    masked in full.
    """
    if depth > MAX_DEPTH:
        raise TooDeep()
    if isinstance(value, str):
        return mask_text(value, found, keep_long_numbers=path in keep)
    digits = _number_as_text(value)
    if digits is not None:
        masked = mask_text(digits, found, keep_long_numbers=path in keep)
        return value if masked == digits else masked
    if isinstance(value, dict):
        return {mask_text(k, found) if isinstance(k, str) else k:
                mask_value(v, found, depth + 1, path=f"{path}.{k}" if path else str(k), keep=keep)
                for k, v in value.items()}
    if isinstance(value, list):
        return [mask_value(v, found, depth + 1, path=path, keep=keep) for v in value]
    return value


@dataclass
class Minimized:
    record: dict[str, Any]
    removed: list[str]
    masked: Masked


def _field_tree(allowed: tuple[str, ...]) -> dict[str, dict]:
    """Turn ["items.sku", "name"] into {"items": {"sku": {}}, "name": {}}."""
    tree: dict[str, dict] = {}
    for path in allowed:
        node = tree
        for part in path.split("."):
            node = node.setdefault(part, {})
    return tree


def _keep(value: Any, tree: dict[str, dict], path: str, removed: list[str], depth: int) -> Any:
    """Default deny at every depth: an object keeps only the sub-fields listed for it."""
    if depth > MAX_DEPTH:
        raise TooDeep()
    if isinstance(value, dict):
        kept = {}
        for key, inner in value.items():
            if key in tree:
                kept[key] = _keep(inner, tree[key], f"{path}.{key}", removed, depth + 1)
            else:
                removed.append(f"{path}.{key}" if isinstance(key, str) else path)
        return kept
    if isinstance(value, list):
        return [_keep(inner, tree, path, removed, depth + 1) for inner in value]
    return value


def minimize_record(record: dict[str, Any], allowed: tuple[str, ...],
                    keep_numbers: tuple[str, ...] = ()) -> Minimized:
    """Keep only `allowed` fields (dotted paths reach inside objects), then mask
    personal data inside them.

    An object nested in an allowed field keeps only the sub-fields listed with
    dots (`items.sku`); with none listed, it comes through empty. So a field
    like `items` can't carry a name and address the policy never approved.

    `keep_numbers` lists allowed fields (dotted paths) whose long numbers are
    not masked; see `mask_text`.
    """
    tree = _field_tree(allowed)
    keep = frozenset(keep_numbers)
    found = Masked()
    removed: list[str] = []
    kept: dict[str, Any] = {}
    for key, value in record.items():
        if key not in tree:
            removed.append(key)
            continue
        text = strip_invisible(value) if isinstance(value, str) else _number_as_text(value)
        if text is not None:
            kind = _always_masked(text)
            if kind == "long_number" and key in keep:
                kept[key] = value if not isinstance(value, str) else text  # exempted, with a reason
            elif kind is not None:
                found.add(kind)
                kept[key] = PLACEHOLDERS[kind]
            elif _is_whole_contact(text):
                kept[key] = value if not isinstance(value, str) else text  # the policy allowed this field
            else:
                masked = mask_text(text, found, keep_long_numbers=key in keep)
                kept[key] = value if (masked == text and not isinstance(value, str)) else masked
        else:
            kept[key] = mask_value(_keep(value, tree[key], key, removed, 1), found, 1, path=key, keep=keep)
    return Minimized(record=kept, removed=sorted(removed), masked=found)
