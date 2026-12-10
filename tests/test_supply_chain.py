"""Versions and dependencies stay honest: every import is pinned, every pin matches what's installed."""

import ast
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
