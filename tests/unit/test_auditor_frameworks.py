"""Issue #266, framework-specific audits: the framework list exists in four places (menu, auditor API, dashboard API,
admin page). They must name the same 28 frameworks, and the dashboard API must filter on the same findings.framework
values each framework page shows; otherwise an auditor would get a different list than a member on the same page."""
import ast
import importlib.util
import re
from pathlib import Path

import pytest

pytestmark = [pytest.mark.flow("E2E-AUD-003"), pytest.mark.severity("P1")]

REPO = Path(__file__).resolve().parents[2]
PUBLIC = REPO / "frontend" / "public"


def _dash():
    spec = importlib.util.spec_from_file_location("dash_lambda_unit", REPO / "get-dashboard-data" / "lambda_function.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _handler_keys():
    """AUDIT_FRAMEWORKS read from the source: importing the handler needs a database driver the unit run lacks."""
    tree = ast.parse((REPO / "backend" / "src" / "api" / "auditor_handler.py").read_text(encoding="utf-8"))
    node = next(n for n in tree.body if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "AUDIT_FRAMEWORKS")
    return {key for g in ast.literal_eval(node.value) for key, _ in g["items"]}


def _nav_keys():
    src = (PUBLIC / "nav.js").read_text(encoding="utf-8")
    block = src[src.index("var FRAMEWORK_GROUPS"):src.index("function fwPage")]
    return set(re.findall(r"\['([a-z0-9_]+)\.html'", block))


def test_the_four_lists_name_the_same_frameworks():
    AUDIT_FRAMEWORK_KEYS = _handler_keys()
    labels = (REPO / "frontend" / "src" / "settings" / "Auditors.tsx").read_text(encoding="utf-8")
    block = labels[labels.index("FRAMEWORK_LABELS"):labels.index("const frameworkLabel")]
    admin_keys = set(re.findall(r"\b([a-z0-9_]+):\s*\"", block))
    nav = _nav_keys()
    assert len(nav) == 28
    assert AUDIT_FRAMEWORK_KEYS == nav
    assert set(_dash().AUDITOR_FRAMEWORKS) == nav
    assert admin_keys == nav


@pytest.mark.parametrize("key", sorted(_nav_keys()))
def test_the_api_filters_on_what_the_page_shows(key):
    """Each framework page filters the dashboard findings with fw==='…' (upper case). The auditor view must return
    exactly those framework values, so the page looks the same for an auditor as for a member."""
    page = (PUBLIC / f"{key}.html").read_text(encoding="utf-8")
    shown = set(re.findall(r"fw\s*===\s*['\"]([^'\"]+)['\"]", page))
    api = set(_dash().AUDITOR_FRAMEWORKS[key])
    if not shown:   # ISO 42001 lists its controls statically and filters nothing
        assert key == "iso42001"
        return
    assert shown == api, (key, shown, api)


def test_the_api_names_are_real_framework_values():
    dash = _dash()
    known = {n.upper() for n in dash.MAPPED_FRAMEWORK_NAMES} | {
        "CIS AWS FOUNDATIONS BENCHMARK V5.0.0", "AWS FOUNDATIONAL SECURITY BEST PRACTICES"}
    for key, names in dash.AUDITOR_FRAMEWORKS.items():
        assert set(names) <= known, (key, names)
