"""CLI tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from baysoz_gqlgate.cli import main
from baysoz_gqlgate.report import to_sarif


OPS = 'query A { user(id: "1") { id } }'


def _write(tmp_path: Path, content: str) -> str:
    path = tmp_path / "ops.graphql"
    path.write_text(content, encoding="utf-8")
    return str(path)


def test_version_attributes_baysöz_labs(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    out = capsys.readouterr().out
    assert exc.value.code == 0
    assert "Baysöz Labs <baysozlabs@proton.me>" in out
    assert "gqlgate 0.1.0" in out


def test_help_attributes_baysöz_labs(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    out = capsys.readouterr().out
    assert exc.value.code == 0
    assert "Baysöz Labs <baysozlabs@proton.me>" in out
    assert "SARIF CI gates" in out


def test_text_and_json_and_sarif(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = _write(tmp_path, OPS)
    assert main([path, "--kind", "operations", "--format", "text"]) == 0
    assert "Baysöz Labs" in capsys.readouterr().out
    assert main([path, "--kind", "operations", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["vendor"] == "Baysöz Labs <baysozlabs@proton.me>"
    assert main([path, "--kind", "operations", "--format", "sarif"]) == 0
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0"
    assert "Baysöz Labs" in sarif["runs"][0]["tool"]["driver"]["fullName"]


def test_fail_gate(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    hostile = _write(
        tmp_path,
        "query Introspect { __schema { queryType { name } } }",
    )
    assert main([hostile, "--kind", "operations"]) == 1
    capsys.readouterr()
    assert main([hostile, "--kind", "operations", "--fail-on", "critical"]) == 0
    capsys.readouterr()


def test_sarif_has_rule_metadata() -> None:
    from baysoz_gqlgate.analyzer import analyze_operations

    result = analyze_operations(
        "query Introspect { __schema { queryType { name } } }", "ops.graphql"
    )
    sarif = json.loads(to_sarif([result]))
    assert sarif["runs"][0]["tool"]["driver"]["rules"]
