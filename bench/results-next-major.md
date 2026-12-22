# Next major: RBAC read path

Branch `perf/next-major`, on top of `perf/2026-12` (the "current major" rows). Same workload as
`results.md`: one request = 10 permission checks and 1 role check for one user.

SQL statements, deterministic (`node bench/authz.mjs count`, with `BASELINE_ROOT` = `perf/2026-12`):

| Adapter | Variant | First request | Next 99 requests, same user | 11 checks, no request context |
|---|---|---:|---:|---:|
| TypeORM, Drizzle | current major | 2 | 198 | 11 |
| | next major | 2 | 0 | 2 |
| | next major, `cache: false` | 2 | 198 | 11 |
| MikroORM, Prisma | current major | 3 | 297 | 12 |
| | next major | 2 | 0 | 2 |
| | next major, `cache: false` | 2 | 198 | 11 |

Time was not measured again: the cache code is the one timed in `results.md`.

## Breaking changes

1. **The cross-request cache is on by default, for 5 seconds.** A grant changed outside this
   process's store (another instance, raw SQL, a transaction committed later) applies after at most
   5 seconds instead of on the next request. Migration: `cache: false` restores today's behaviour;
   or call `AuthzGrantsCache.forget(user)` / `.clear()` after such a write.
2. **MikroORM reads role names with one SQL join** instead of two `em.find()`. Global filters
   registered on the authz entities no longer apply to it (they never did to the permission read).
3. **Prisma reads role names with `$queryRawUnsafe`** when the client has it, falling back to the
   model delegates. Client extensions and middleware on `userRole` / `role` no longer see this read.
   A schema with custom `@@map` names pays one failed statement before the fallback.
