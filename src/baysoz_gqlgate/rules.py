"""Deterministic rule catalog for Baysöz Labs <baysozlabs@proton.me> GraphQL analysis."""

from __future__ import annotations

RULES: dict[str, dict[str, str]] = {
    "GQL001": {
        "title": "Unbounded list field without pagination arguments",
        "severity": "medium",
        "remediation": "Require first/last/after/before or a connection wrapper on list fields.",
    },
    "GQL002": {
        "title": "Field lacks an authorization directive",
        "severity": "high",
        "remediation": "Apply the configured auth directive to protected root fields.",
    },
    "GQL003": {
        "title": "Sensitive field exposed by name",
        "severity": "high",
        "remediation": "Remove or explicitly authorize sensitive fields such as password or token.",
    },
    "GQL004": {
        "title": "Query depth exceeds policy limit",
        "severity": "medium",
        "remediation": "Enforce a server-side query depth limit and reject deeper operations.",
    },
    "GQL005": {
        "title": "Query complexity exceeds policy limit",
        "severity": "medium",
        "remediation": "Compute and enforce query cost before execution.",
    },
    "GQL006": {
        "title": "Alias fan-out exceeds policy limit",
        "severity": "high",
        "remediation": "Limit alias count and batching on untrusted operations.",
    },
    "GQL007": {
        "title": "Introspection operation in production document",
        "severity": "medium",
        "remediation": "Disable introspection or require an authenticated internal context.",
    },
    "GQL008": {
        "title": "Directive redefinition shadowing authorization controls",
        "severity": "high",
        "remediation": (
            "Remove client-side directive definitions that shadow server authorization directives."
        ),
    },
    "GQL009": {
        "title": "Excessive variable definition count",
        "severity": "low",
        "remediation": "Reduce variable count or enforce a server-side limit.",
    },
    "GQL010": {
        "title": "Custom scalar without validation contract",
        "severity": "low",
        "remediation": "Declare scalar input constraints or replace with a constrained scalar.",
    },
}


def rule(rule_id: str) -> dict[str, str]:
    return RULES[rule_id]
