# Architecture — baysoz-gqlgate

**Baysöz Labs** <baysozlabs@proton.me>

## Components

- `src/baysoz_gqlgate/cli.py` — argparse entry point (`gqlgate`), attribution in `--help`/`--version`, policy loading, fail-on gate, output routing.
- `src/baysoz_gqlgate/analyzer.py` — GraphQL document parsing, SDL schema building, recursive fragment-aware traversal, rule evaluation, adversarial witness stats.
- `src/baysoz_gqlgate/rules.py` — stable rule catalog with severity and remediation text.
- `src/baysoz_gqlgate/models.py` — immutable `Finding`, mutable `AnalysisResult`, severity ordering and SARIF severity mapping.
- `src/baysoz_gqlgate/report.py` — deterministic text, JSON, and SARIF 2.1.0 reporters with vendor attribution.

## Data flow

```text
input files (.graphql)
        │
        ▼
cli.main ──policy──> analyzer.analyze
                         │
                         ├── graphql.parse
                         ├── build_ast_schema (SDL)
                         └── AST visitors (operations)
        │
        ▼
AnalysisResult[Finding...]
        │
        ▼
report.{to_text,to_json,to_sarif} ──> stdout or --output
        │
        ▼
exit code: 0 pass / 1 gated finding / 2 invalid input
```

## Determinism guarantees

- No network, subprocess, clock, or random calls at runtime.
- Stable sort order for findings by location then rule ID.
- SARIF rules emitted once per run with fixed metadata.
- Policy thresholds are explicit integers from a JSON file or defaults.

## Security model

- Parse only local files supplied by the operator.
- Bounded recursion via fragment `seen` sets in depth computation.
- No evaluation of GraphQL values, no resolver execution, no code generation.
- Input size and alias/complexity limits are configurable to prevent pathological analysis cost.

## Quality gates

`pytest`, `ruff check --select E,F,W,S,B .`, and `semgrep --config p/default --error .` must pass with zero findings before release.

— Baysöz Labs <baysozlabs@proton.me>
