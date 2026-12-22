---
"@dudousxd/nestjs-authz": patch
"@dudousxd/nestjs-authz-mikro-orm": patch
"@dudousxd/nestjs-authz-prisma": patch
"@dudousxd/nestjs-authz-typeorm": patch
"@dudousxd/nestjs-authz-drizzle": patch
---

Fix a cross-tenant leak in the per-request memo. A request that checked an ability in one tenant and then switched (`Context.withTenant()`, `Context.setTenant()`, `runInTenantScope()`, or a `tenant` resolver that changes its answer) got the first tenant's permissions and roles for the rest of the request. Memoized reads are now kept per tenant scope. Custom providers can name anything else their answer depends on with the optional `cacheScope(user)`.
