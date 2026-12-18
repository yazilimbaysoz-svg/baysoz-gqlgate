# Market research — baysoz-gqlgate

**Baysöz Labs** <baysozlabs@proton.me> — 2026 ecosystem analysis for the appsec-redteam division.

## Method

The existing portfolio file `/home/runner/work/_temp/existing-repos.json` was mined first. It contains roughly one hundred Baysöz Labs offline conformance oracles, which establishes a house style: deterministic rules, adversarial witnesses, text/JSON/SARIF output, and CI gates with no servers or local LLMs. Live GitHub signal was then collected using `gh search repos` and `gh search issues` for GraphQL attack-surface tooling, authorization gaps, CSP/CI policy gates, and agent-security red-team work.

Representative live observations:

- `gh search repos "graphql security linter cli"` returned no high-signal result; `"graphql attack surface scanner"` returned only `bugsyhewitt/enshroud` (0 stars, updated 2026-11-29), a bug-bounty-oriented scanner with no deterministic CI/SARIF contract.
- `gh search issues "GraphQL authorization bypass BOLA"` returned no substantive issue corpus, while `gh search issues "CSP strict-dynamic bypass"` surfaced active W3C WebAppSec debate (`w3c/webappsec-csp#823`, 2026-10-17) and Trusted Types integration friction (`jquery/jquery#4948`, 2025-09-24).
- `gh search repos "AI agent security red team"` returned `srixram08/TrustForge` (2 stars) and zero-star curriculum/lab repositories, confirming that 2026 agent-security tooling is early and fragmented.
- `gh search issues "mcp tool-poisoning detection"` showed many open cross-validation and coverage issues (`Agent-Threat-Rule/agent-threat-rules#727`, `vishnu-77/secchecker#31`, `vishnu-77/secchecker#34`), reinforcing the need for offline, deterministic red-team evidence rather than live-agent dependence.
- The portfolio already includes `baysoz-originbound`, `baysoz-cspforge`, `baysoz-authzgate`, `baysoz-mcpshade`, and `baysoz-skillbound`; adding another CORS/CSP/MCP tool would be redundant.

## Gap

GraphQL is a high-value production attack surface with a mature parser ecosystem but weak offline CI enforcement. Existing projects are either live scanners (require a target, non-deterministic) or linters with no red-team semantics. There is no high-star, deterministic, SARIF-native oracle that evaluates **both** SDL hardening posture and client-supplied operation documents for depth, complexity, alias fan-out, introspection, directive shadowing, and sensitive-field exposure.

## Justification

1. **Genuinely needed:** GraphQL APIs are routinely exposed through CI/CD platforms and mobile clients. Unbounded lists, missing auth directives, and alias amplification are recurring source of BOLA/DoS/introspection findings.
2. **Non-trivial:** the engine uses a real GraphQL AST (`graphql-core`), recursive fragment-aware traversal, cycle-safe depth/cost computation, schema introspection, and a stable 10-rule catalog with severity mapping.
3. **Modern stack:** Python 3.13+, `uv`, no heavy services, no local LLM, deterministic outputs.
4. **Red-team fit:** the tool forges adversarial operation witnesses (deep nesting, alias fan-out, introspection, shadow directives) and converts them into SARIF results with evidence and remediation.
5. **Non-redundant:** it is distinct from Baysöz Labs' `authzgate` (HTTP authorization matrix), `originbound` (CORS/postMessage), `cspforge` (CSP), and `netpol-oracle` (Kubernetes NetworkPolicy).

## Conclusion

`baysoz-gqlgate` is the highest-value non-duplicative addition for the appsec-redteam division: an offline, deterministic GraphQL trust-boundary oracle with production-grade CI gates.

— Baysöz Labs <baysozlabs@proton.me>
