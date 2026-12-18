"""Analyzer tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

from pathlib import Path

import pytest

from baysoz_gqlgate.analyzer import analyze, analyze_operations


SDL = """
schema { query: Query }
directive @auth on FIELD_DEFINITION
scalar DateTime
type User { id: ID!, email: String, passwordHash: String }
type Query {
  users: [User!]!
  user(id: ID!): User @auth
  apiToken: String
}
"""

OPS = """
query Deep { a { b { c { d { e { f { g { h { i { j { id } } } } } } } } } } }
query Wide { a: user(id: "1") { id } b: user(id: "2") { id } c: user(id: "3") { id } }
query Introspect { __schema { queryType { name } } }
fragment F on User { id }
"""


def _write(tmp_path: Path, name: str, content: str) -> str:
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    return str(path)


def test_sdl_detects_list_auth_sensitive_and_scalar(tmp_path: Path) -> None:
    result = analyze(_write(tmp_path, "schema.graphql", SDL), "sdl")
    ids = {f.rule_id for f in result.findings}
    assert {"GQL001", "GQL002", "GQL003", "GQL010"} <= ids
    assert result.stats["fields"] >= 6
    assert not result.ok


def test_sdl_passes_with_guardrails(tmp_path: Path) -> None:
    safe = """
    schema { query: Query }
    directive @auth on FIELD_DEFINITION
    type Query { health: String @auth }
    """
    result = analyze(_write(tmp_path, "safe.graphql", safe), "sdl")
    assert result.findings == []
    assert result.ok


def test_operations_detect_all_adversarial_patterns(tmp_path: Path) -> None:
    result = analyze(
        _write(tmp_path, "ops.graphql", OPS),
        "operations",
        {"max_depth": 5, "max_complexity": 5, "max_aliases": 2, "max_variables": 1},
    )
    ids = {f.rule_id for f in result.findings}
    assert {"GQL004", "GQL005", "GQL006", "GQL007"} <= ids
    assert len(result.stats["operations"]) == 3
    assert result.stats["fragments"] == 1


def test_directive_shadowing() -> None:
    result = analyze_operations(
        "directive @auth on FIELD_DEFINITION\nquery Q { x }",
        "shadow.graphql",
    )
    shadow = [f for f in result.findings if f.rule_id == "GQL008"]
    assert len(shadow) == 1
    assert shadow[0].evidence["directives"] == ["auth"]


def test_auto_detection(tmp_path: Path) -> None:
    sdl = analyze(_write(tmp_path, "schema.graphql", SDL))
    ops = analyze(_write(tmp_path, "ops.graphql", OPS))
    assert sdl.stats["types"] >= 1
    assert len(ops.stats["operations"]) == 3


def test_bad_input_raises() -> None:
    with pytest.raises(ValueError, match="unknown input kind"):
        analyze("x", "bogus")
