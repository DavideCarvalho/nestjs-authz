---
"@dudousxd/nestjs-authz-mikro-orm": patch
"@dudousxd/nestjs-authz-prisma": patch
"@dudousxd/nestjs-authz-typeorm": patch
"@dudousxd/nestjs-authz-drizzle": patch
---

`AuthzRbacModule` takes an opt-in `cache: { ttlMs, maxEntries? }` that reuses a user's roles and permissions across requests, per user and tenant. A change made through a store on the same connection applies to the next request; any other change after at most `ttlMs`, or at once with `AuthzGrantsCache.forget(user)` / `.clear()`. Off by default.
