"""Text, JSON and SARIF 2.1.0 reporters for Baysöz Labs gqlgate."""

from __future__ import annotations

import json
from typing import Any

from .models import SARIF_LEVEL, SECURITY_SEVERITY, AnalysisResult
from .rules import RULES

TOOL_ATTRIBUTION = "Baysöz Labs <baysozlabs@proton.me>"


def to_json(result: AnalysisResult) -> str:
    payload = {
        "tool": "baysoz-gqlgate",
        "vendor": TOOL_ATTRIBUTION,
        **result.to_dict(),
    }
    return json.dumps(payload, indent=2, sort_keys=True)


def to_text(result: AnalysisResult) -> str:
    lines = [
        "baysoz-gqlgate — Baysöz Labs <baysozlabs@proton.me>",
        f"target: {result.target}",
        f"verdict: {'PASS' if result.ok else 'FAIL'}",
        f"findings: {len(result.findings)}",
    ]
    for finding in result.findings:
        lines.append(
            f"[{finding.rule_id}] {finding.severity.upper()} {finding.location}: {finding.message}"
        )
    return "\n".join(lines)


def to_sarif(results: list[AnalysisResult]) -> str:
    sarif_rules: list[dict[str, Any]] = []
    seen: set[str] = set()
    runs: list[dict[str, Any]] = []
    for result in results:
        findings: list[dict[str, Any]] = []
        for finding in result.findings:
            if finding.rule_id not in seen:
                seen.add(finding.rule_id)
                meta = RULES[finding.rule_id]
                sarif_rules.append(
                    {
                        "id": finding.rule_id,
                        "name": meta["title"],
                        "shortDescription": {"text": meta["title"]},
                        "fullDescription": {"text": f"{meta['title']} — {TOOL_ATTRIBUTION}"},
                        "helpUri": f"https://github.com/yazilimbaysoz-svg/baysoz-gqlgate#{finding.rule_id.lower()}",
                        "properties": {
                            "security-severity": SECURITY_SEVERITY[finding.severity],
                            "tags": ["security", "graphql", finding.severity],
                        },
                    }
                )
            findings.append(
                {
                    "ruleId": finding.rule_id,
                    "level": SARIF_LEVEL[finding.severity],
                    "message": {"text": finding.message},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": result.target},
                                "region": {"startLine": _line_number(finding.location)},
                            }
                        }
                    ],
                    "properties": {
                        "vendor": TOOL_ATTRIBUTION,
                        "evidence": finding.evidence,
                        "remediation": finding.remediation,
                    },
                }
            )
        runs.append(
            {
                "tool": {
                    "driver": {
                        "name": "baysoz-gqlgate",
                        "version": "0.1.0",
                        "fullName": f"baysoz-gqlgate by {TOOL_ATTRIBUTION}",
                        "rules": sarif_rules,
                    }
                },
                "results": findings,
            }
        )
    return json.dumps(
        {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": runs,
        },
        indent=2,
        sort_keys=True,
    )


def _line_number(location: str) -> int:
    parts = location.split(":")
    if len(parts) > 1 and parts[1].isdigit():
        return int(parts[1])
    return 1
