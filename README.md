# baysoz-gqlgate

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-gqlgate/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-gqlgate/actions/workflows/ci.yml)
[![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Baysöz Labs](https://img.shields.io/badge/maintained%20by-Bays%C3%B6z%20Labs-black.svg)](https://github.com/yazilimbaysoz-svg)

**Offline GraphQL SDL and operation security oracle with deterministic SARIF CI gates.**
Built by **Baysöz Labs** — <baysozlabs@proton.me>.

`gqlgate` is a zero-service, zero-network CLI/library for appsec-redteam engineers. It parses GraphQL SDL and operation documents with `graphql-core`, applies deterministic adversarial rules, and emits text, JSON, or SARIF 2.1.0 for CI enforcement. No local LLM, no telemetry, no runtime dependency on a GraphQL server.

## Why

GraphQL deployments fail in repeatable ways: unbounded list fields become amplification vectors, root fields miss authorization directives, sensitive fields leak through generated schemas, client-supplied operation documents smuggle introspection and alias fan-out, and directive redefinitions can shadow server controls. `gqlgate` turns those failure modes into deterministic, reviewable CI signals.

## Install

```bash
uv tool install git+https://github.com/yazilimbaysoz-svg/baysoz-gqlgate.git
# or, from a checkout:
uv venv && uv pip install -e .
```

Requires **Python 3.13+**. Runtime dependency: `graphql-core`.

## Real CLI output

```console
$ gqlgate tests/fixtures/hostile.graphql --kind operations --policy tests/fixtures/policy.json
baysoz-gqlgate — Baysöz Labs <baysozlabs@proton.me>
target: tests/fixtures/hostile.graphql
verdict: FAIL
findings: 2
[GQL006] HIGH tests/fixtures/hostile.graphql:2:Wide: Operation 'Wide' uses 3 aliases (limit 2).
[GQL007] MEDIUM tests/fixtures/hostile.graphql:3:Introspect: Operation 'Introspect' performs schema introspection.

$ gqlgate --version
gqlgate 0.1.0 — Baysöz Labs <baysozlabs@proton.me>
```

## Usage

```bash
gqlgate schema.graphql --kind sdl --format sarif --output gqlgate.sarif
gqlgate ops.graphql --kind operations --policy policy.json --fail-on high
gqlgate schema.graphql ops.graphql --format json
```

Exit codes: `0` clean (or below `--fail-on` threshold), `1` policy gate failed, `2` invalid input.

Policy file example:

```json
{"max_depth": 8, "max_complexity": 100, "max_aliases": 20, "max_variables": 20}
```

## Rules

| ID | Severity | Check |
|---|---|---|
| GQL001 | medium | Unbounded list field without pagination arguments |
| GQL002 | high | Root field without authorization directive |
| GQL003 | high | Sensitive field-name pattern (password/token/secret/SSN) |
| GQL004 | medium | Operation depth over policy limit |
| GQL005 | medium | Operation cost over policy limit |
| GQL006 | high | Alias fan-out over policy limit |
| GQL007 | medium | Introspection in production operation document |
| GQL008 | high | Client-side directive redefinition shadowing auth controls |
| GQL009 | low | Excessive variable definitions |
| GQL010 | low | Custom scalar without validation contract |

## Architecture

```text
CLI (argparse) ──> analyzer.py ──> graphql-core parser
                     │              ├── SDL rule engine (GQL001-003, GQL010)
                     │              └── operation rule engine (GQL004-009)
                     ▼
                 models.py (Finding/AnalysisResult) ──> report.py
                                                         ├── text
                                                         ├── JSON
                                                         └── SARIF 2.1.0
```

Full detail: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/MARKET_RESEARCH.md](docs/MARKET_RESEARCH.md).

## Quality gates

```bash
uv venv && uv pip install -e . && uv pip install pytest
uv run pytest -q
ruff check --select E,F,W,S,B .
semgrep --config p/default --error .
```

## Attribution

Copyright © 2026 **Baysöz Labs** <baysozlabs@proton.me>. Released under the [MIT License](LICENSE).
