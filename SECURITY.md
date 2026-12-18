# Security policy — baysoz-gqlgate

**Baysöz Labs** <baysozlabs@proton.me>

## Scope

This project is an offline analyzer for GraphQL SDL and operation documents. It does not connect to targets, execute resolvers, or store credentials.

## Reporting vulnerabilities

Email **baysozlabs@proton.me** with a minimal reproducer, affected version, impact, and suggested fix. Please do not open public issues for undisclosed vulnerabilities.

## Supported versions

Only the latest release on `main` receives security fixes.

## Safe usage

- Run against untrusted documents only in a disposable CI sandbox; GraphQL documents can be deeply nested.
- Set `max_depth`, `max_complexity`, `max_aliases`, and `max_variables` in a JSON policy for hostile inputs.
- Treat SARIF evidence fields as sensitive: they may contain field names from private schemas.

## Operational guarantees

No telemetry, no network, no local LLM, and no secret logging. All attribution is Baysöz Labs <baysozlabs@proton.me>.

— Baysöz Labs <baysozlabs@proton.me>
