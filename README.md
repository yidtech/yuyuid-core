# yuyuid-core

Shared Go core library for YIDTech services (Fiber v2, GORM + PostgreSQL, Redis, Keycloak OIDC/Admin, SMTP mailer, i18n response envelope, and shared utilities).

## Module

```
github.com/YIDTech/yuyuid-core
```

## Packages

- `config` — Environment configuration loading (`Load`) and fail-fast validation (`Validate`) for App, DB, Redis, Auth (`dev` / `keycloak`), Keycloak, and SMTP.
- `database` — GORM PostgreSQL connection (`Connect`, `Close`), `BaseModel` / `AuditModel`, and Postgres error helpers (`IsDuplicateKey`, `IsForeignKeyViolation`).
- `dictionary` — Embedded i18n message catalog (`en`, `id`) with placeholder interpolation and `Register` support for service-specific messages.
- `httpx` — Pagination helpers, strict JSON `BodyParser`, and `go-playground/validator` wrapper.
- `logger` — Structured `slog` logger factory (`New`).
- `middleware` — `RequireAuth`, `RequireRoles` (realm roles), `RequirePermission`/`HasPermission` (client roles of `KEYCLOAK_RESOURCE_CLIENT`, exposed as `Principal.Permissions`; dev mode falls back to `DEV_USER_PERMISSIONS`), `User`/`Principal` context helpers, `RequestLogger`, and Redis-backed `AccountRateLimit`.
- `person` — Keycloak-compatible human name validator (`CleanName`).
- `platform/accounttoken` — Single-use SHA-256 account flow tokens stored in Redis.
- `platform/keycloak` — Local RS256 JWKS JWT `Verifier` (L1 memory + L2 Redis cache + singleflight) and Keycloak `AdminClient` (users, passwords, and client-role mappings: `ClientUUID`, `UserClientRoles`, `Add/RemoveUserClientRoles`; client-role lookups need `realm-management: view-clients`).
- `platform/mailer` — Transactional SMTP `Mailer` + templates (`MemoryMailer` for tests).
- `platform/redis` — `go-redis` wrapper with JSON/string/GetDel/rate-limit helpers.
- `server` — Fiber app factory (`NewApp`), `/health` & `/ready` probes, and `Module` / GORM `Model` registries (`Register`, `RegisterModel`, `Models`).
- `tools/genmodules` — CLI generator (`go generate`) that scans `internal/modules/*/register.go` and writes `internal/modules/modules_gen.go`.
- `utils` — Env helpers (`GetEnv*`), `JSON` SQL/JSON type, `ParseLevel`, `ValidateUUID`.
- `utils/response` — Standardized `{ schema: { errors, message, code }, data, pagination }` JSON envelope and Fiber `ErrorHandler`.
- `utils/typ` — Custom GORM/JSON types (`Date`, `Money`, `Color`).

## Usage in a Service

For local side-by-side development before publishing a tagged release:

```go
require github.com/YIDTech/yuyuid-core v0.0.0

replace github.com/YIDTech/yuyuid-core => ../yuyuid-core
```

Run tests:

```bash
make test
```
