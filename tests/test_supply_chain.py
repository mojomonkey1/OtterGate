"""Versions and dependencies stay honest: every import is pinned, every pin matches what's installed."""

import ast
import re
import importlib.metadata
import sys
import tomllib
from pathlib import Path

from ottergate import __version__

REPO = Path(__file__).resolve().parent.parent
PYPROJECT = tomllib.loads((REPO / "pyproject.toml").read_text())

# Import name -> package name, where they differ.
IMPORT_TO_PACKAGE = {"yaml": "pyyaml", "mcp_types": "mcp-types"}


def pins() -> dict[str, str]:
    result = {}
    for spec in PYPROJECT["project"]["dependencies"]:
        name, _, version = spec.partition("==")
        assert version, f"{spec!r} is not pinned to an exact version"
        result[name.lower()] = version
    return result


def third_party_imports() -> set[str]:
    found = set()
    for path in (REPO / "ottergate").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            else:
                continue
            for name in names:
                top = name.split(".")[0]
                if top != "ottergate" and top not in sys.stdlib_module_names and top != "__future__":
                    found.add(top)
    return found


def test_package_version_matches_pyproject():
    assert __version__ == PYPROJECT["project"]["version"]


def test_every_dependency_is_pinned_exactly():
    pins()


def test_every_third_party_import_is_a_pinned_dependency():
    pinned = pins()
    for module in third_party_imports():
        package = IMPORT_TO_PACKAGE.get(module, module).lower()
        assert package in pinned, f"ottergate imports {module!r} but {package!r} is not pinned in pyproject.toml"


def test_installed_versions_match_the_pins():
    for package, version in pins().items():
        assert importlib.metadata.version(package) == version, f"{package} installed version differs from pin"


# Zero-width spaces, direction marks and overrides, word joiners, and the byte-order mark.
HIDDEN = re.compile("[%s-%s%s-%s%s-%s%s]" % tuple(map(chr, (0x200B, 0x200F, 0x202A, 0x202E, 0x2060, 0x2069, 0xFEFF))))


def test_no_hidden_characters_anywhere_in_the_repo():
    """Invisible and direction-changing characters can make code read differently
    to a reviewer than to Python ("trojan source"). Tests that need them use
    escape sequences instead."""
    offenders = []
    for path in REPO.rglob("*"):
        if ".git" in path.parts or not path.is_file():
            continue
        if path.suffix not in {".py", ".md", ".yaml", ".yml", ".toml", ".txt", ".lock"}:
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if HIDDEN.search(line):
                offenders.append(f"{path.relative_to(REPO)}:{number}")
    assert offenders == []


def test_workflow_actions_are_pinned_to_commits():
    workflow = (REPO / ".github" / "workflows" / "tests.yml").read_text()
    uses = re.findall(r"uses:\s*(\S+)", workflow)
    assert uses, "no actions found"
    for action in uses:
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", action), f"{action} is not pinned to a commit SHA"
    assert not re.search(r"^\s*pull_request_target\s*:", workflow, re.MULTILINE)
    assert re.search(r"permissions:\s*\n\s*contents:\s*read", workflow)


def test_python_source_is_plain_ascii():
    """Look-alike letters (a Cyrillic 'o', a Unicode hyphen) can make code read
    differently than it runs. Test data that needs them uses escapes."""
    offenders = [
        f"{path.relative_to(REPO)}:{n}"
        for path in REPO.rglob("*.py") if ".git" not in path.parts
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1)
        if not line.isascii()
    ]
    assert offenders == []
