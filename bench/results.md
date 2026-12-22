# RBAC read path: before and after (2026-12)

Baseline: `cd59141` (`origin/main`). Branch: `perf/2026-12`. Node 24, Postgres 16 in a local
container (MikroORM: in-memory SQLite; Prisma: the documented structural client over `pg`).

One request = 10 permission checks and 1 role check for one user, through `Gate`.

## SQL statements (deterministic)

| Adapter | Variant | First request | Next 99 requests, same user | 11 checks with no request context |
|---|---|---:|---:|---:|
| TypeORM, Drizzle | baseline | 3 | 297 | 21 |
| | branch | 2 | 198 (-33%) | 11 (-48%) |
| | branch, `cache` on | 2 | 0 | 2 |
| MikroORM, Prisma | baseline | 3 | 297 | 12 |
| | branch | 3 | 297 (no change) | 12 (no change) |
| | branch, `cache` on | 3 | 0 | 3 |

`cache` is opt-in. "Next 99 requests" is the best case: the same user inside `ttlMs`, no writes.

## Time (500 users in rotation, 8 concurrent, 7 interleaved rounds, median [min-max])

| Adapter | Variant | requests/s | Process CPU, us/request |
|---|---|---:|---:|
| TypeORM | baseline | 3446 [1567-3842] | 263.9 [225.5-330.2] |
| | branch | 2930 [1683-4783] | 247.4 [185.9-282.2] |
| | branch, `cache` on | 49989 [14448-57141] | 20.8 [18.7-52.8] |
| Drizzle | baseline | 1144 [439-2278] | 557.3 [422.6-1095.8] |
| | branch | 1159 [434-2566] | 616.3 [426.7-1377.7] |
| | branch, `cache` on | 11117 [2479-37792] | 67.2 [27.4-224.5] |

The machine was shared and busy (load 17-24 on 8 cores), so only the `cache` rows are outside the
noise. Without `cache`, this table shows no throughput gain.

One `getPermissionsForUser` call, both versions alternating in one process (40 rounds of 150):

| Adapter | Variant | CPU, us/call | Wall, us/call |
|---|---|---:|---:|
| TypeORM | baseline | 276 [134-894] | 2366 [1290-4492] |
| | branch | 188 [117-565] | 1774 [836-3020] |
| Drizzle | baseline | 394 [276-800] | 1755 [972-3981] |
| | branch | 415 [280-651] | 1988 [874-4191] |

TypeORM ran its two statements one after the other, so merging them saves a round trip. Drizzle ran
them in parallel: it now sends one statement and holds one connection instead of two, but a call is
not faster.

## Reproduce

See the header of `bench/authz.mjs` and `bench/store-read.mjs`.
