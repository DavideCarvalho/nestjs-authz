---
"@dudousxd/nestjs-authz": patch
"@dudousxd/nestjs-authz-drizzle": patch
"@dudousxd/nestjs-authz-inertia": patch
"@dudousxd/nestjs-authz-mikro-orm": patch
"@dudousxd/nestjs-authz-prisma": patch
"@dudousxd/nestjs-authz-testing": patch
"@dudousxd/nestjs-authz-typeorm": patch
---

Support the official 1.0 releases: the `@nestjs/authorization` peer range is now `^0.1.3 || ^1.0.0`
(and, on the core package, `@nestjs/authentication` is `^0.1.5 || ^1.0.0`). Nothing else changes;
0.1.x keeps working. The core package's `CanArgsResolver` stays authz's tuple-typed resolver, distinct
from the official `CanArgsResolver<P, A>`; both are accepted as the `@Can()` argument.
