"""Offline GraphQL SDL and operation security analysis engine.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from graphql import (
    FieldNode,
    FragmentDefinitionNode,
    FragmentSpreadNode,
    InlineFragmentNode,
    OperationDefinitionNode,
    SelectionSetNode,
    build_ast_schema,
    parse,
)

from .models import AnalysisResult, Finding
from .rules import RULES

SENSITIVE = re.compile(
    r"(password|passwd|secret|token|apikey|api_key|privatekey|private_key|creditcard|ssn)",
    re.IGNORECASE,
)
AUTH_DIRECTIVES = {"auth", "requireauth", "authorized", "isauthenticated", "guard"}
PAGINATION = {"first", "last", "after", "before", "limit", "offset", "page", "cursor"}


def _make_finding(rule_id: str, location: str, message: str, **evidence: Any) -> Finding:
    meta = RULES[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=meta["severity"],
        message=message,
        location=location,
        evidence=evidence,
        remediation=meta["remediation"],
    )


def _type_name(node: Any) -> str:
    if node is None:
        return ""
    return getattr(getattr(node, "type", None), "name", "") or str(getattr(node, "type", ""))


def _name_at(value: Any, path: str) -> str:
    current = value
    for part in path.split("."):
        current = getattr(current, part, None)
        if current is None:
            return ""
    name = getattr(current, "name", None)
    return str(name.value) if hasattr(name, "value") else str(name or "")


def _line(node: Any) -> int:
    token = getattr(getattr(node, "loc", None), "start_token", None)
    return int(getattr(token, "line", 0) or 0)


def analyze_sdl(source: str, target: str = "schema.graphql") -> AnalysisResult:
    doc = parse(source)
    schema = build_ast_schema(doc)
    findings: list[Finding] = []
    type_count = 0
    field_count = 0
    custom_scalars: list[str] = []

    for definition in doc.definitions:
        kind = getattr(definition, "kind", "")
        if kind == "custom_scalar_definition" or kind == "scalar_type_definition":
            scalar = _name_at(definition, "name")
            custom_scalars.append(scalar)
            findings.append(
                _make_finding(
                    "GQL010",
                    f"{target}:{_line(definition)}",
                    f"Custom scalar {scalar!r} has no declared validation contract.",
                    scalar=scalar,
                )
            )

    query_type = schema.query_type
    root_fields = list(query_type.fields.values()) if query_type else []
    for field in root_fields:
        if field.ast_node is None:
            continue
        field_name = field.ast_node.name.value
        field_count += 1
        type_str = str(field.type)
        is_list = type_str.startswith("[")
        directives = {
            getattr(d.name, "value", str(d.name)) for d in (field.ast_node.directives or ())
        }
        normalised = {d.lower().lstrip("@") for d in directives}
        source_args = {getattr(a.name, "value", "") for a in (field.ast_node.arguments or ())}
        location = f"{target}:{_line(field.ast_node)}:{field_name}"

        if is_list and not (source_args & PAGINATION):
            findings.append(
                _make_finding(
                    "GQL001",
                    location,
                    f"List field {field_name!r} has no pagination guard arguments.",
                    field=field_name,
                    type=type_str,
                )
            )

        if not (normalised & AUTH_DIRECTIVES):
            findings.append(
                _make_finding(
                    "GQL002",
                    location,
                    f"Root field {field_name!r} has no authorization directive.",
                    field=field_name,
                    directives=sorted(normalised),
                )
            )

        if SENSITIVE.search(field_name):
            findings.append(
                _make_finding(
                    "GQL003",
                    location,
                    f"Root field {field_name!r} matches a sensitive-data name pattern.",
                    field=field_name,
                )
            )

    for definition in doc.definitions:
        if getattr(definition, "kind", "") == "object_type_definition":
            type_count += 1
            fields = getattr(definition, "fields", None) or []
            for fd in fields:
                field_count += 1
                fname = fd.name.value
                if SENSITIVE.search(fname):
                    line = _line(fd)
                    findings.append(
                        _make_finding(
                            "GQL003",
                            f"{target}:{line}:{fname}",
                            f"Field {fname!r} matches a sensitive-data name pattern.",
                            field=fname,
                        )
                    )

    findings.sort(key=lambda f: (f.location, f.rule_id))
    return AnalysisResult(
        target=target,
        findings=findings,
        stats={"types": type_count, "fields": field_count, "custom_scalars": custom_scalars},
    )


def _selection_depth(
    selection_set: SelectionSetNode | None,
    fragments: dict[str, FragmentDefinitionNode],
    seen: frozenset[str] = frozenset(),
) -> int:
    if selection_set is None:
        return 0
    depth = 0
    for selection in selection_set.selections:
        if isinstance(selection, FieldNode):
            depth = max(depth, 1 + _selection_depth(selection.selection_set, fragments, seen))
        elif isinstance(selection, FragmentSpreadNode):
            name = selection.name.value
            if name in fragments and name not in seen:
                frag = fragments[name]
                depth = max(depth, _selection_depth(frag.selection_set, fragments, seen | {name}))
        elif isinstance(selection, InlineFragmentNode):
            depth = max(depth, _selection_depth(selection.selection_set, fragments, seen))
    return depth


def _alias_count(
    selection_set: SelectionSetNode | None, fragments: dict[str, FragmentDefinitionNode]
) -> int:
    if selection_set is None:
        return 0
    count = 0
    for selection in selection_set.selections:
        if isinstance(selection, FieldNode):
            if selection.alias is not None:
                count += 1
            count += _alias_count(selection.selection_set, fragments)
        elif isinstance(selection, FragmentSpreadNode):
            frag = fragments.get(selection.name.value)
            if frag is not None:
                count += _alias_count(frag.selection_set, fragments)
        elif isinstance(selection, InlineFragmentNode):
            count += _alias_count(selection.selection_set, fragments)
    return count


def _cost(
    selection_set: SelectionSetNode | None,
    fragments: dict[str, FragmentDefinitionNode],
    depth: int = 0,
) -> int:
    if selection_set is None:
        return 0
    total = 0
    for selection in selection_set.selections:
        if isinstance(selection, FieldNode):
            total += 1 + _cost(selection.selection_set, fragments, depth + 1)
        elif isinstance(selection, FragmentSpreadNode):
            frag = fragments.get(selection.name.value)
            if frag is not None:
                total += _cost(frag.selection_set, fragments, depth + 1)
        elif isinstance(selection, InlineFragmentNode):
            total += _cost(selection.selection_set, fragments, depth + 1)
    return total


def _uses_introspection(
    selection_set: SelectionSetNode | None, fragments: dict[str, FragmentDefinitionNode]
) -> bool:
    if selection_set is None:
        return False
    for selection in selection_set.selections:
        if isinstance(selection, FieldNode) and selection.name.value in {"__schema", "__type"}:
            return True
        if isinstance(selection, FragmentSpreadNode):
            frag = fragments.get(selection.name.value)
            if frag is not None and _uses_introspection(frag.selection_set, fragments):
                return True
        if isinstance(selection, InlineFragmentNode) and _uses_introspection(
            selection.selection_set, fragments
        ):
            return True
    return False


def analyze_operations(
    source: str,
    target: str = "operations.graphql",
    max_depth: int = 8,
    max_complexity: int = 100,
    max_aliases: int = 20,
    max_variables: int = 20,
) -> AnalysisResult:
    doc = parse(source)
    fragments = {d.name.value: d for d in doc.definitions if isinstance(d, FragmentDefinitionNode)}
    findings: list[Finding] = []
    operations: list[dict[str, Any]] = []

    for definition in doc.definitions:
        if not isinstance(definition, OperationDefinitionNode):
            continue
        name = definition.name.value if definition.name else "anonymous"
        line = _line(definition)
        location = f"{target}:{line}:{name}"
        depth = _selection_depth(definition.selection_set, fragments)
        aliases = _alias_count(definition.selection_set, fragments)
        complexity = _cost(definition.selection_set, fragments)
        variables = len(definition.variable_definitions or ())
        operations.append(
            {
                "name": name,
                "depth": depth,
                "aliases": aliases,
                "complexity": complexity,
                "variables": variables,
            }
        )
        if depth > max_depth:
            findings.append(
                _make_finding(
                    "GQL004",
                    location,
                    f"Operation {name!r} depth {depth} exceeds limit {max_depth}.",
                    operation=name,
                    depth=depth,
                    limit=max_depth,
                )
            )
        if complexity > max_complexity:
            findings.append(
                _make_finding(
                    "GQL005",
                    location,
                    f"Operation {name!r} cost {complexity} exceeds limit {max_complexity}.",
                    operation=name,
                    complexity=complexity,
                    limit=max_complexity,
                )
            )
        if aliases > max_aliases:
            findings.append(
                _make_finding(
                    "GQL006",
                    location,
                    f"Operation {name!r} uses {aliases} aliases (limit {max_aliases}).",
                    operation=name,
                    aliases=aliases,
                    limit=max_aliases,
                )
            )
        if _uses_introspection(definition.selection_set, fragments):
            findings.append(
                _make_finding(
                    "GQL007",
                    location,
                    f"Operation {name!r} performs schema introspection.",
                    operation=name,
                )
            )
        if variables > max_variables:
            findings.append(
                _make_finding(
                    "GQL009",
                    location,
                    f"Operation {name!r} declares {variables} variables (limit {max_variables}).",
                    operation=name,
                    variables=variables,
                    limit=max_variables,
                )
            )

    client_directives = sorted(
        {
            getattr(d.name, "value", "")
            for d in doc.definitions
            if getattr(d, "kind", "") == "directive_definition"
        }
    )
    shadowed = sorted(set(client_directives) & AUTH_DIRECTIVES)
    if shadowed:
        findings.insert(
            0,
            _make_finding(
                "GQL008",
                target,
                f"Client document redefines authorization directive(s): {', '.join(shadowed)}.",
                directives=shadowed,
            ),
        )

    findings.sort(key=lambda f: (f.location, f.rule_id))
    return AnalysisResult(
        target=target,
        findings=findings,
        stats={"operations": operations, "fragments": len(fragments)},
    )


def analyze(
    input_path: str, kind: str = "auto", policy: dict[str, Any] | None = None
) -> AnalysisResult:
    if kind not in {"auto", "sdl", "operations"}:
        msg = f"unknown input kind: {kind}"
        raise ValueError(msg)
    path = Path(input_path)
    source = path.read_text(encoding="utf-8")
    policy = policy or {}
    if kind == "auto":
        kind = (
            "operations"
            if re.search(r"\b(query|mutation|subscription)\b", source)
            and "type Query" not in source
            else "sdl"
        )
    if kind == "sdl":
        return analyze_sdl(source, str(path))
    return analyze_operations(
        source,
        str(path),
        max_depth=int(policy.get("max_depth", 8)),
        max_complexity=int(policy.get("max_complexity", 100)),
        max_aliases=int(policy.get("max_aliases", 20)),
        max_variables=int(policy.get("max_variables", 20)),
    )
