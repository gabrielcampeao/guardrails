"""Enforce zero comments, zero placeholders, zero AI traces, and no prose hyphens."""

from __future__ import annotations

import ast
import inspect
import io
import re
import textwrap
import tokenize
from pathlib import Path

import pytest

import guardrails
import guardrails.integrations

ROOT = Path(__file__).resolve().parents[1]
PY_DIRS = ("src", "tests", "projects", "scripts", "examples")
ALL_PYTHON_FILES = sorted(path for folder in PY_DIRS for path in (ROOT / folder).rglob("*.py"))
MARKDOWN_FILES = sorted(
    [
        ROOT / "README.md",
        ROOT / "CONTRIBUTING.md",
        ROOT / "SECURITY.md",
        ROOT / "CODE_OF_CONDUCT.md",
        ROOT / "CHANGELOG.md",
        *(ROOT / "docs").glob("*.md"),
        *(ROOT / "projects").rglob("*.md"),
    ]
)
SVG_FILES = sorted((ROOT / "docs" / "assets").glob("*.svg"))
FUNCTION_NODES = (ast.FunctionDef, ast.AsyncFunctionDef)

PLACEHOLDER_WORDS = re.compile(
    r"\b(?:TODO|FIXME|XXX|HACK|TBD|NotImplementedError)\b",
    re.IGNORECASE,
)


def _private_docstrings(tree: ast.Module) -> list[str]:
    found: list[str] = []

    def visit(node: ast.AST, public_scope: bool) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.ClassDef, *FUNCTION_NODES)):
                public = public_scope and not child.name.startswith("_")
                if not public and ast.get_docstring(child):
                    found.append(child.name)
                visit(child, public and isinstance(child, ast.ClassDef))

    visit(tree, True)
    return found


@pytest.mark.parametrize("path", ALL_PYTHON_FILES, ids=lambda p: p.relative_to(ROOT).as_posix())
def test_python_files_have_no_comments_and_no_placeholders(path: Path) -> None:
    """Ensure zero inline comments, zero private docstrings, and zero placeholder markers."""
    source = path.read_text(encoding="utf-8")
    comments = [
        token.start[0]
        for token in tokenize.generate_tokens(io.StringIO(source).readline)
        if token.type == tokenize.COMMENT
    ]
    assert comments == [], f"comments found in {path} on lines {comments}"
    assert _private_docstrings(ast.parse(source)) == []
    if path.name != "test_code_style.py":
        assert PLACEHOLDER_WORDS.search(source) is None


def _public_objects() -> list[tuple[str, object]]:
    objects: list[tuple[str, object]] = []
    for module in (guardrails, guardrails.integrations):
        for name in module.__all__:
            value = getattr(module, name)
            is_own = getattr(value, "__module__", "").startswith("guardrails")
            if is_own and (inspect.isclass(value) or inspect.isfunction(value)):
                objects.append((name, value))
    return objects


@pytest.mark.parametrize(("name", "value"), _public_objects(), ids=lambda item: str(item))
def test_public_api_is_documented(name: str, value: object) -> None:
    """Verify every exported class and function carries its own docstring."""
    node = ast.parse(textwrap.dedent(inspect.getsource(value))).body[0]
    assert isinstance(node, (ast.ClassDef, *FUNCTION_NODES))
    assert ast.get_docstring(node), f"{name} has no docstring"


def _strip_code_and_urls(markdown: str) -> str:
    without_fences = re.sub(r"```[\s\S]*?```", "", markdown)
    without_inline = re.sub(r"`[^`]+`", "", without_fences)
    without_html = re.sub(r"<[^>]+>", "", without_inline)
    without_images = re.sub(r"!\[([^\]]*)\]\([^\)]+\)", r"\1", without_html)
    without_links = re.sub(r"\[([^\]]+)\]\([^\)]+\)", r"\1", without_images)
    without_urls = re.sub(r"https?://\S+", "", without_links)
    kept_lines = [
        line for line in without_urls.splitlines() if not re.match(r"^\s*\|[\s:|>-]+\|\s*$", line)
    ]
    return "\n".join(kept_lines)


@pytest.mark.parametrize("path", MARKDOWN_FILES, ids=lambda p: p.relative_to(ROOT).as_posix())
def test_markdown_prose_contains_no_hyphens_or_dashes(path: Path) -> None:
    """Ensure zero hyphens, en dashes, or em dashes appear in documentation prose."""
    raw = path.read_text(encoding="utf-8")
    assert "\u2013" not in raw, f"en dash in {path}"
    assert "\u2014" not in raw, f"em dash in {path}"
    assert PLACEHOLDER_WORDS.search(raw) is None
    prose = _strip_code_and_urls(raw)
    hyphen_hits = [
        line.strip() for line in prose.splitlines() if "-" in re.sub(r"^\s*-\s+", "", line)
    ]
    assert hyphen_hits == [], f"hyphens found in prose of {path}: {hyphen_hits}"


@pytest.mark.parametrize("path", SVG_FILES, ids=lambda p: p.name)
def test_svg_text_labels_contain_no_dashes_or_hyphens(path: Path) -> None:
    """Verify visible SVG text elements contain no hyphens, en dashes, or em dashes."""
    raw = path.read_text(encoding="utf-8")
    assert "\u2013" not in raw
    assert "\u2014" not in raw
    labels = re.findall(r"<text[^>]*>(.*?)</text>", raw)
    bad = [lbl for lbl in labels if "-" in lbl]
    assert bad == [], f"hyphen in SVG label of {path.name}: {bad}"


def test_repository_contains_no_agent_or_skill_artifacts() -> None:
    """Ensure no AI agent, skill, cursor, or claude directories exist in the repo."""
    forbidden = {
        ".claude",
        ".cursor",
        ".agents",
        ".agent",
        ".skills",
        "AGENTS.md",
        "CLAUDE.md",
        "SKILL.md",
        ".cursorrules",
    }
    present = {p.name for p in ROOT.rglob("*") if ".git" not in p.parts and ".venv" not in p.parts}
    assert forbidden.isdisjoint(present)
