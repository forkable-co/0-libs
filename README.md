<p align="center">
  <img src=".github/banner.svg" alt="0-libs — shared crates" width="100%">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/shared%20crates-475569?style=flat-square&labelColor=475569" alt="shared crates">&nbsp;
  <img src="https://img.shields.io/badge/license-MPL--2.0-2563eb?style=flat-square" alt="MPL-2.0">&nbsp;
  <img src="https://img.shields.io/badge/deploy-self--hosted-16a34a?style=flat-square" alt="self-hosted">&nbsp;
  <img src="https://img.shields.io/badge/stack-Rust-475569?style=flat-square" alt="Rust">&nbsp;
  <a href="https://github.com/forkable-co/suite"><img src="https://img.shields.io/badge/%E2%AC%A2%20forkable%20suite-475569?style=flat-square&labelColor=0b1020" alt="part of the forkable suite"></a>
</p>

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

## Part of the forkable suite

`0-libs` is one piece of the **[forkable suite](https://github.com/forkable-co/suite)** — a self-hostable alternative to Microsoft&nbsp;365 / Google&nbsp;Workspace, built for NGOs and the social sector. One sign-in (Keycloak), one content plane (file0), your server.

[suite](https://github.com/forkable-co/suite) · [gateway](https://github.com/forkable-co/gateway) · [id0](https://github.com/forkable-co/id0) · [file0](https://github.com/forkable-co/file0) · [word0](https://github.com/forkable-co/word0) · [grid0](https://github.com/forkable-co/grid0) · [pdf0](https://github.com/forkable-co/pdf0) · [plan0](https://github.com/forkable-co/plan0) · [type0](https://github.com/forkable-co/type0)
