---
name: authz-rbac-seams
description: >
  Add persisted roles & permissions to @dudousxd/nestjs-authz through its optional,
  grant-only seams. PERMISSION_PROVIDER (a PermissionProvider with hasPermission and an
  optional getPermissions) grants named abilities no policy defines (posts.publish) — it never
  bypasses a policy that defines the ability (the policy has the final word; only superAdmin
  short-circuits it); getPermissions enables
  segment wildcard matching (granted posts.* satisfies posts.update, * satisfies anything).
  ROLE_PROVIDER (a RoleProvider.getRoles) feeds coarse checks gate.hasRole / @Roles (RolePolicy), unioned
  with the user-object defaultRoleResolver (reads user.roles / user.role). Both tokens are
  capability symbols the ORM adapters (@dudousxd/nestjs-authz-typeorm / -prisma / -mikro-orm / -drizzle)
  register via AuthzRbacModule; seams are grant-only — a false result never DENIES, it falls
  through. Covers resolveRoles override and zero-table role checks.
metadata:
  type: core
  library: "@dudousxd/nestjs-authz"
  library_version: "0.9.0"
  framework: nestjs
---

# Persisted RBAC seams

The core stays zero-DB. Persisted roles/permissions plug in through two **optional,
grant-only** seams the Gate consults via `@Optional()` capability tokens:

- `PERMISSION_PROVIDER` → a `PermissionProvider` (feeds `PermissionPolicy` / `@Permission` and
  the `Gate`'s named abilities that no policy defines).
- `ROLE_PROVIDER` → a `RoleProvider` (feeds `gate.hasRole` / `@Roles`).

When neither is registered, the Gate behaves exactly as before. **Grant-only** means a
provider returning `false`/nullish never DENIES — it falls through to normal resolution.

## Setup

The simplest path is an ORM adapter's `AuthzRbacModule`, which builds a store and
registers both seams. Example with the Prisma adapter (which takes `store` or `client`;
MikroORM takes `store`; the TypeORM and Drizzle siblings also accept `connectionName` /
`storeOptions` to build the store from the official connection instead of a prebuilt `store`):

```ts
import { Module } from '@nestjs/common';
import { AuthorizationModule } from '@nestjs/authorization';
import { AuthzModule } from '@dudousxd/nestjs-authz';
import { AuthzRbacModule } from '@dudousxd/nestjs-authz-prisma';
import { PrismaClient } from '@prisma/client';

const prisma = new PrismaClient();

@Module({
  imports: [
    AuthorizationModule.forRoot(),
    AuthzModule.forRoot(),
    AuthzRbacModule.forRoot({ client: prisma }), // builds the store, registers the seams
  ],
})
export class AppModule {}
```

Grant permissions/roles through the store, then the Gate consults them automatically:

```ts
await store.givePermissionToRole('editor', 'posts.publish');
await store.assignRole({ type: 'user', id: 7 }, 'editor');

await gate.forUser(user).allows('posts.publish'); // true via PERMISSION_PROVIDER
await gate.forUser(user).hasRole('editor');        // true via ROLE_PROVIDER
```

On routes, the same seams answer through the official guard as the core's official policies:

```ts
@Permission('posts.publish')                                 // = @Can(PermissionPolicy, 'has', permission('posts.publish'))
@Roles('editor')                                             // = @Can(RolePolicy, 'has', roles('editor'))
@Can(PermissionPolicy, 'hasAll', permission('posts.publish', 'posts.delete'))
```

Both extend `AuthzPolicy`, so `superAdmin` grants them; `gate.hasRole()` is a plain fact and
ignores it.

Admin-UI management lives on every adapter's store too (same semantics everywhere):
`syncRolePermissions(role, names)` replaces a role's permission set, `getRolePermissions(roles)`
returns `{ [role]: permissionNames }` (missing roles absent), `deleteRole(role)` removes the role
with its links and assignments, `listRoleAssignments({ tenantId?, role?, user?, source? })` lists
raw `{ userType, userId, role, source, tenantId }` rows (`tenantId: null` = global only, a string =
that tenant's scoped rows only), and `removeUser(user)` drops all of a user's assignments.

Tenant scope: role assignments can be global or per tenant (`assignRole(user, role, { tenantId })`;
MikroORM needs `createAuthzEntitySchemas({}, { tenantScoped: true })`, Prisma a `tenantId` column
plus `tenantScoped: true`). Each `AuthzRbacModule` picks the tenant of a check: a scope
forced by `runInTenantScope` (the dev tools) first; then its `tenant`
resolver (`(user) => id | null | undefined`); then, with tenancy on (`tenancy: 'inherit'`
follows `ContextModule.forRoot({ tenancy: { enabled: true } })`; `false` opts out), the context
tenant from `Context.setTenant`; with tenancy off, TypeORM/Drizzle read `Context.tenantId()` and
MikroORM/Prisma check global assignments only. With nested tenants, assignments held at every
level of the active chain the module honours apply (`tenancy.kinds`, else the context's `kinds`;
`tenancy.family` narrows to one family). `tenancy: { roles: { owner: 'org_admin' } }` maps
the caller's `tenant.role` at each honoured level to authz roles (context user only). No tenant
(`tenantless`) or no request = global assignments only, unless `tenancy.required` (default: the
context's) is set — then a check with no tenant throws `TenantRequiredError` (403,
`E_TENANT_REQUIRED`). `all`/`system` (`Context.allTenants()` and siblings) stay global even
when required.

## Core patterns

### A hand-rolled PermissionProvider

Implement the interface and bind `PERMISSION_PROVIDER` yourself when you do not use an
adapter. Implement `getPermissions` to opt into wildcard matching:

```ts
import type { PermissionProvider, User } from '@dudousxd/nestjs-authz';
import { PERMISSION_PROVIDER } from '@dudousxd/nestjs-authz';

class MyPermissions implements PermissionProvider {
  hasPermission(user: User, permission: string) {
    return this.exactGrants(user).includes(permission); // exact-match fast path
  }
  getPermissions(user: User) {
    return this.grantsFor(user); // e.g. ['posts.*'] — core matches posts.update against it
  }
}
// provide: { provide: PERMISSION_PROVIDER, useClass: MyPermissions }
```

The core runs segment-based wildcard matching against `getPermissions`: a granted
`posts.*` satisfies `posts.update`; `*` satisfies anything. `hasPermission` is the
exact-match contract for providers that do not list grants.

Within one request (nestjs-context) the Gate fetches `getPermissions` and
`RoleProvider.getRoles` once per user and tenant scope and reuses them for every check in that
scope (keyed by the row the user names — its class or `type` plus `id`, so ORMs without an
identity map share entries; a plain object without `type` is keyed by identity, so two users
that only share an `id` never share an entry); a grant made
mid-request applies from the next request. When the set misses, the Gate still calls
`hasPermission` (it may grant on the resource). Set `readonly exhaustivePermissions = true`
when `getPermissions` already lists everything `hasPermission` can grant, so a miss is
answered without another lookup; the ORM adapters' providers do.

Entries are kept per tenant, so `Context.withTenant()` / `Context.setTenant()` /
`runInTenantScope()` inside a request, or a `tenant` resolver that changes its answer, fetch
again. A custom provider whose answer depends on anything else besides the user names it with
the optional `cacheScope(user): string`.

The ORM adapters reuse store reads across requests for 5 seconds by default (`cache: false` turns it off):
`AuthzRbacModule.forRoot({ store, cache: { ttlMs: 5_000 } })`. Changes through a store on the same
connection apply to the next request; any other change (another instance, raw SQL, a transaction
committed later) after at most `ttlMs`, or at once after `AuthzGrantsCache.forget(user)` (that
user's grants changed) / `.clear()` (what a role grants changed).

### Zero-table role checks (no provider)

`gate.hasRole` / `@Roles` work with **no** RBAC tables: the `defaultRoleResolver` reads
`user.roles` (`string[]`) OR `user.role` (`string | string[]`) off the user object.
Override the shape with `resolveRoles`:

```ts
AuthzModule.forRoot({
  resolveRoles: (user) => (user as { groups: string[] }).groups, // derive roles differently
});
```

When BOTH a `ROLE_PROVIDER` and the resolver yield roles, the Gate takes their **union**.

## Common mistakes

### 1. Expecting a PermissionProvider to DENY

```ts
// Wrong — returning false to "block" an ability does nothing: the seam is grant-only,
// so a policy/gate can still allow it. This is not how you revoke access.
hasPermission(user: User, permission: string) {
  return this.isBanned(user) ? false : this.grants(user).includes(permission);
}

// Correct — denial belongs in the policy/superAdmin; the provider only GRANTS.
hasPermission(user: User, permission: string) {
  return this.grants(user).includes(permission); // false simply falls through
}
```

Mechanism: the provider only grants — `false`/`undefined` falls through to the ad-hoc gate and
never denies. It is asked after the policy: a string ability a linked policy defines is the
policy's to decide, whatever the user's permissions; only `superAdmin` (and a
`DECISION_PROVIDER`) come first. Source: `packages/core/src/permission-provider.ts` (grant
semantics), `packages/core/src/rbac.ts` (`grants`), `packages/core/src/gate.ts` (`decideString`).

### 2. Re-implementing wildcard matching in your adapter

```ts
// Wrong — manually expanding wildcards inside hasPermission duplicates core logic and
// drifts (e.g. handling 'posts.*' but not '*').
hasPermission(user, permission) {
  return this.grants(user).some((g) => g === '*' || permission.startsWith(g.replace('.*','')));
}

// Correct — expose getPermissions and let the core do segment matching.
getPermissions(user) { return this.grants(user); } // 'posts.*', '*' handled by core
```

Mechanism: when `getPermissions` is present the core applies `permissionSatisfied`
segment matching, so wildcard semantics are identical across every adapter.
Source: `packages/core/src/permission-provider.ts` (getPermissions docs),
`packages/core/src/permission-matcher.ts` (`permissionSatisfied`).

### 3. Granting permissions for an anonymous request

```ts
// Wrong — assuming the permission seam runs for unauthenticated callers.
await gate.allows('posts.publish'); // anonymous → seam is skipped, denies

// Correct — the seam only grants for an authenticated user; resolve/pass one.
await gate.forUser(user).allows('posts.publish');
```

Mechanism: the permission-provider grant is gated on `maybeUser !== NO_USER`, so an
anonymous request never reaches it and follows the default-deny path.
Source: `packages/core/src/gate.ts` (`resolveBase` — `maybeUser !== NO_USER && permissionProviderGrants(...)`).
