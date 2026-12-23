# 0-libs

Shared crates for the forkable-co **0 suite**. The *substrate* — auth, tenancy, authz, HTTP scaffolding and
the command layer — that every app builds on, so a security fix lands once and reaches all of them.

> **The rule that keeps this safe:** 0-libs holds plumbing, not product. Parsers, codecs, protocols, auth,
> tenancy. **App-specific policy stays in the app.** A crate here that knew about sprints, FHIR or documents
> would be a framework that fights every new app. See `0-contrib` core rules 8–9.

## Crates

| Crate | Lib name | What it is | Status |
|-------|----------|------------|--------|
| [`zero-tenant`](crates/zero-tenant) | `zero_tenant` | Postgres RLS tenant scoping (`begin_tenant`, `app.tenant_id`) | ✅ extracted |
| [`zero-auth`](crates/zero-auth) | `zero_auth` | argon2 passwords, API-token hashing, session + bearer identity | ✅ extracted |
| [`zero-command`](crates/zero-command) | `zero_command` | command registry — the audit/undo/agent-control spine | ✅ the moat |
| [`zero-http`](crates/zero-http) | `zero_http` | shared `AppError` → clean HTTP responses (more scaffolding to come) | ✅ seeded |
| `zero-authz` | `zero_authz` | the ReBAC check layer (engine is generic; object types stay in the app) | ⏳ next |
| [`zero-i18n`](crates/zero-i18n) | `zero_i18n` | i18n runtime: reads the [`0-i18n`](https://github.com/forkable-co/0-i18n) TSV catalogs (locale→base→English, plurals, placeholders). Catalog **data** lives in `0-i18n`, embedded at build time. | 🌱 seeded |
| [`zero-live`](crates/zero-live) | `zero_live` | warm per-`(tenant, entity)` live editing sessions + per-key patch broadcast (generic over engine/patch; store, transport & authz stay app-side) | ✅ extracted |

Crate names use `zero-` because a Rust crate name can't start with a digit; the repo and the brand are `0`.

## Consuming it

Every app pins **all** 0-libs crates to **one** `rev` that is merged on `main` here. A `rev` move is its own PR.

```toml
# in an app's Cargo.toml [workspace.dependencies]
zero-tenant = { git = "https://github.com/forkable-co/0-libs", rev = "<one-rev>" }
zero-auth   = { git = "https://github.com/forkable-co/0-libs", rev = "<one-rev>" }
```

## What stays in the app

`zero-auth` gives you the *primitives* (hash/verify, token hashing, session + bearer identity). The
`signup`/`login` handlers stay in the app — they touch app tables (`tenants`, `memberships`, the authz
tuples) and that's policy, not plumbing.

MPL-2.0.
