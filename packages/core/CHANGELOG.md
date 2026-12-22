# @dudousxd/nestjs-authz

## 1.0.1

### Patch Changes

- [#131](https://github.com/DavideCarvalho/nestjs-authz/pull/131) [`b82169b`](https://github.com/DavideCarvalho/nestjs-authz/commit/b82169bdabed3dd4a2416a032c1e79e4a8e4f76d) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - Fix a cross-tenant leak in the per-request memo. A request that checked an ability in one tenant and then switched (`Context.withTenant()`, `Context.setTenant()`, `runInTenantScope()`, or a `tenant` resolver that changes its answer) got the first tenant's permissions and roles for the rest of the request. Memoized reads are now kept per tenant scope. Custom providers can name anything else their answer depends on with the optional `cacheScope(user)`.

## 1.0.0

### Major Changes

- [#117](https://github.com/DavideCarvalho/nestjs-authz/pull/117) [`2fd63c9`](https://github.com/DavideCarvalho/nestjs-authz/commit/2fd63c9bc844f246138c5c18eb6ab45f4a99fced) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - Refresh dependencies to their latest versions and promote every package still at 0.x to 1.0.0.

## 0.13.2

### Patch Changes

- fix(deps): update dependency @dudousxd/nestjs-diagnostics to <1.0.0 ([#111](https://github.com/DavideCarvalho/nestjs-authz/issues/111))

## 0.13.1

### Patch Changes

- [#104](https://github.com/DavideCarvalho/nestjs-authz/pull/104) [`7391fc8`](https://github.com/DavideCarvalho/nestjs-authz/commit/7391fc8ca81f316aaca509bf78011f924d786488) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - Support the official 1.0 releases: the `@nestjs/authorization` peer range is now `^0.1.3 || ^1.0.0`
  (and, on the core package, `@nestjs/authentication` is `^0.1.5 || ^1.0.0`). Nothing else changes;
  0.1.x keeps working. The core package's `CanArgsResolver` stays authz's tuple-typed resolver, distinct
  from the official `CanArgsResolver<P, A>`; both are accepted as the `@Can()` argument.

## 0.13.0

### Minor Changes

- [#80](https://github.com/DavideCarvalho/nestjs-authz/pull/80) [`30d2e98`](https://github.com/DavideCarvalho/nestjs-authz/commit/30d2e986a7c2adc9b5d8464dc4a419f35e30a6eb) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - `authorizeByRoles({ roles, loginPath })` and `authorizeByPermission(permission, { loginPath })` send a guest to the app's sign-in page instead of the console's bare 401. A page load is redirected to `loginPath?redirect=<page>`, and a console API call answers 401 with that `redirectTo`, which the console follows. A signed-in user without access still gets 403. Set `redirectParam` to rename the `redirect` parameter.

## 0.12.0

### Minor Changes

- [#76](https://github.com/DavideCarvalho/nestjs-authz/pull/76) [`d2a9b06`](https://github.com/DavideCarvalho/nestjs-authz/commit/d2a9b06c398b80c68957ae573c1f5bd866a9ff72) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - Add MCP dev tools: `AuthzModule` registers `authz_explain_check`, `authz_list_effective_roles` and `authz_list_effective_permissions` in the Aviary dev-tools slot (`Symbol.for('@dudousxd/aviary:dev-tools')`, created when absent). They register without an `authorize`, so the agent dev endpoint's `devTools.authorize` gates them (open outside production, denied in production without it); a hub that cannot gate console-less libs leaves them out. `devTools: { loadSubject, loadResource }` hands checks your models (default: `resolveUser` and `resourceLoaders`); `devTools: false` turns the tools off. New: `gate.explainFor(user, ability, resource?)`, `runInTenantScope(tenantId, fn)`, and `RoleProvider.describeRbac?(user)`, which the RBAC adapters implement; the adapters honour a scope forced by `runInTenantScope` ahead of their `tenant` resolver and the context tenant.

- [#76](https://github.com/DavideCarvalho/nestjs-authz/pull/76) [`d2a9b06`](https://github.com/DavideCarvalho/nestjs-authz/commit/d2a9b06c398b80c68957ae573c1f5bd866a9ff72) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - Tenancy for nested tenants, tenant families and required tenants (nestjs-context's chain contract, read structurally, so older contexts keep working):

  - A role or grant assigned at any level of the active tenant chain applies (a clinic role counts inside its units). `tenancy.kinds` picks the levels, and the context's own `kinds` apply when the module sets none.
  - `tenancy.roles` maps the caller's role at every level of the chain.
  - New `tenancy.family` option.
  - New `tenancy.required` option, defaulting to the context's. A check with no tenant throws `TenantRequiredError` (403, `E_TENANT_REQUIRED`) instead of running in the global scope.
  - Console `authorize` helpers, the MCP dev tools, and the new `runWithoutRequiredTenant(fn)` pass `required: false`.
  - `describeRbac` reports the `tenantChain`.

## 0.11.0

### Minor Changes

- [#74](https://github.com/DavideCarvalho/nestjs-authz/pull/74) [`35421dc`](https://github.com/DavideCarvalho/nestjs-authz/commit/35421dc5b09bd271d5087d26e8536191ef6ba342) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - **Breaking:** require Node.js 24 or newer (`engines.node` is now `>=24`; it was `>=22`, and `>=20` for `-client` and `-react`). CI tests on Node 24 and 26. No API changes: see the Upgrading page in the docs.

## 0.10.0

### Minor Changes

- [#71](https://github.com/DavideCarvalho/nestjs-authz/pull/71) [`750a6b3`](https://github.com/DavideCarvalho/nestjs-authz/commit/750a6b3f80deea3803dec8df5f9f8cf67a046ac1) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - Protect Aviary consoles with the Gate. `AuthzModule` now provides the console gate the durable, telescope, media and agent consoles use for `authorize: '<gate name>'`, and exports `authorizeByRoles({ roles })`, `authorizeByPermission(permission)`, `authorizeByToken({ token })` and the console access types (`ConsoleAuthorize`, `ConsoleAuthorizer`, `ConsoleAuthorizeResult`, `ConsoleAuthorizerClass`, `ConsolePolicyCheck`). See "Protecting Aviary consoles" in the docs.

## 0.9.2

### Patch Changes

- [#70](https://github.com/DavideCarvalho/nestjs-authz/pull/70) [`416f0bd`](https://github.com/DavideCarvalho/nestjs-authz/commit/416f0bd7d9340f6f3314017d4925cb89834c4342) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - README fixes: the codegen README no longer describes the removed `PostPolicy` → `Post` name guess and lists `@PolicyFor` among the names that must not be aliased; the core README covers the dropped `DecisionProvider` deny message and the expected boot error under `unannotated: 'allow'`.

## 0.9.1

### Patch Changes

- [#68](https://github.com/DavideCarvalho/nestjs-authz/pull/68) [`febcbc8`](https://github.com/DavideCarvalho/nestjs-authz/commit/febcbc8d2ac290d0f155ea505d2668ef28a4ce17) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - Depend on `@dudousxd/nestjs-diagnostics` `>=0.7.0 <1.0.0` instead of the exact `0.7.1`, so an app on diagnostics 0.8.0 shares one copy (and one channel and capability registry) instead of installing a second one.

## 0.9.0

### Minor Changes

- [#67](https://github.com/DavideCarvalho/nestjs-authz/pull/67) [`32e967f`](https://github.com/DavideCarvalho/nestjs-authz/commit/32e967ffbcd68a97e8effc77af9c16bbbafdc918) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - Build on NestJS's first-party `@nestjs/authorization` instead of a parallel engine. Requires
  NestJS 12, `@nestjs/authorization` ^0.1.3 and Node 22+.

  **Use the official API** for policies (`@Policy()`), route checks (`@Can(Policy, 'ability',
args?)`, `Can.Anyone()`), the global deny-by-default `AuthorizationGuard`, the current user
  (`getUser`) and `AuthorizationService`. Import `AuthorizationModule.forRoot()` next to
  `AuthzModule.forRoot()`.

  **Added on top:**

  - `RolePolicy` (`has`, `hasAll`) and `PermissionPolicy` (`has`, `hasAll`, wildcards) as
    official policies over the RBAC seams; `GatePolicy` (`allows`) for `gate.define()` gates.
  - `@Can()` helpers: `byId(Resource, { param? })` (loads the record with the `ResourceResolver`;
    `authorizedResource(req, Resource)` reads it back), `roles()`, `permission()` /
    `permissions()`, `ability()`, `staticCanArgs()`. Static resolvers carry their args on
    `Symbol.for('@dudousxd/static-can-args')`.
  - `@Roles(...)` and `@Permission(...)` sugar that writes official `@Can` metadata.
  - `@PolicyFor(Resource)`: links a resource to its official policy (and applies `@Policy()`).
  - `AuthzPolicy` base class, `superAdminBefore()` and `decisionProviderBefore()`: the
    `superAdmin` hook and the `DECISION_PROVIDER` (e.g. the Cerbos adapter at
    `@dudousxd/nestjs-authz/cerbos`) for official policies. `superAdmin` receives the resource.
    `RolePolicy` / `PermissionPolicy` ask only `superAdmin`.
  - `Gate.allows/denies/authorize(Policy, ability, ...args)` (delegates to `AuthorizationService`)
    next to the string form; `allowsMany` also takes `{ policy, ability, args }`.
  - The `authz:decision` channel now also carries the official guard's decisions (allowed and
    denied, `reason: 'route'`, with `policy` and `handler`).
  - `PolicyIndex`, `routeRequirements()`, `readCanRequirements()`, `isOfficialPolicy()`,
    `currentUserOf()`.
  - The per-request cache (nestjs-context store) now spans the official guard and the handler:
    `RolePolicy` / `PermissionPolicy` and `Gate` calls share one `getPermissions`, one
    `getRoles` and one `resolveUser` per user per request.
  - `Gate` calls without `forUser()` read `@nestjs/authentication`'s `AuthenticationContext.user`
    (optional peer, resolved through `ModuleRef`). Inside its scope (a call it handles, or
    `AuthenticationContext.run()`) its answer is final, so an anonymous call is a guest;
    nestjs-context's user ref is read only when there is no authentication scope at all.
  - A migration mode, `AuthzModule.forRoot({ unannotated: 'allow' })` (`forRootAsync`: next to
    `useFactory`), for apps that cannot annotate every route at once. With
    `AuthorizationModule.forRoot({ globalGuard: false })`, it registers a global `AuthzGuard` that
    hands every route with `@Can()` requirements to the official `AuthorizationGuard` (same user,
    401/403 and `denied` event) and lets unannotated routes through. The startup fails if the
    official global guard is still on. Default `'deny'`: nothing is registered. `AuthzGuard` is
    exported for `@UseGuards()`.
  - `decorators?: ClassDecorator[]`: class decorators applied to every controller the module
    mounts (the `POST /authz/can` endpoint), which are open to the official guard by default
    (`authorization:can-anyone`). `canEndpoint` and `decorators` are static options.

  **Removed, with no compatibility shim** (move each to the official form): this package's
  `Can` and `Policy` exports and `CanOptions`. The string `@Can('update', Post)` →
  `@Can(PostPolicy, 'update', byId(Post))` (`Can` from `@nestjs/authorization`);
  `@Can('create', Post, { classLevel: true })` → `@Can(PostPolicy, 'create')`;
  `@Can('access-admin')` → `@Can(GatePolicy, 'allows', ability('access-admin'))`;
  `@Policy(Post)` → official `@Policy()` + `@PolicyFor(Post)` (or `@PolicyFor(Post)` alone).

  **Also removed:** `CanGuard`, `RolesGuard`, `PolicyRegistry` (use `PolicyIndex`), `CAN_METADATA`,
  `ROLES_METADATA`, the `policies` and `after` options, deny messages on policy results
  (`PolicyResponse` / `PolicyResult` remain only as `DecisionProvider` verdicts),
  `PolicyNotDecoratedException`, `ResourceResolverMissingException`, `AfterHook`,
  `PolicyMethod`, `PolicyBeforeHook`, `PolicyInstance`.

  **The policy has the final word:** string abilities now ask `superAdmin` →
  `DECISION_PROVIDER` → the linked policy → the persisted permissions → the ad-hoc gate. A
  persisted permission named like a policy ability (`update`) no longer bypasses the policy, in
  checks and in `gate.scope()`; only `superAdmin` does. Permissions still grant named abilities
  no policy defines (`posts.publish`).

  **Behavior changes from the official guard:** routes with no `@Can()` are denied (add
  `@Can.Anyone()`, or migrate with `unannotated: 'allow'`); class- and method-level requirements add up; guests reach policies as
  `null` and are answered 401; only a literal `true` allows; `superAdmin` applies to policies
  that extend `AuthzPolicy` (and to the built-in ones, string `Gate` checks and `gate.scope`).
  `gate.hasRole()` stays a plain fact (no `superAdmin`); `RolePolicy` honors it. A
  `DecisionProvider` and `superAdmin` see a guest as `null` (was `undefined`).

- [#67](https://github.com/DavideCarvalho/nestjs-authz/pull/67) [`32e967f`](https://github.com/DavideCarvalho/nestjs-authz/commit/32e967ffbcd68a97e8effc77af9c16bbbafdc918) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - `@PolicyFor(Resource)` now throws when `Resource` is already linked to a different policy,
  instead of silently replacing the process-wide link. Linking the same pair again stays a
  no-op, and a re-declared class of the same name (a test helper declaring its policy per
  call, a hot reload) still replaces the link.

### Patch Changes

- [#67](https://github.com/DavideCarvalho/nestjs-authz/pull/67) [`32e967f`](https://github.com/DavideCarvalho/nestjs-authz/commit/32e967ffbcd68a97e8effc77af9c16bbbafdc918) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - Fix packages that could be published without files their `exports` point to. `tsc` builds no longer use a `.tsbuildinfo` that can outlive `dist/` and skip emitting files. A new `check:exports` step (also `prepack`) fails the release if any `exports`/`main`/`types` path is missing.

- [#67](https://github.com/DavideCarvalho/nestjs-authz/pull/67) [`32e967f`](https://github.com/DavideCarvalho/nestjs-authz/commit/32e967ffbcd68a97e8effc77af9c16bbbafdc918) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - Document that a `DecisionProvider` deny `message` no longer reaches the 403 in 0.9. The official
  guard answers `{ statusCode: 403, message: 'Forbidden' }`, and `@nestjs/authorization` has no
  deny-with-reason. Added to the 0.8 → 0.9 migration table, with the workaround and what it costs.
  `PolicyResponse`'s doc comment no longer claims the message is published on the decision event.

- [#67](https://github.com/DavideCarvalho/nestjs-authz/pull/67) [`32e967f`](https://github.com/DavideCarvalho/nestjs-authz/commit/32e967ffbcd68a97e8effc77af9c16bbbafdc918) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - A `Gate` string check that reaches a linked `AuthzPolicy` now asks `superAdmin` and the
  `DECISION_PROVIDER` once, not again in the policy's `before()`. Same decision order and verdicts.

- [#67](https://github.com/DavideCarvalho/nestjs-authz/pull/67) [`32e967f`](https://github.com/DavideCarvalho/nestjs-authz/commit/32e967ffbcd68a97e8effc77af9c16bbbafdc918) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - Importing `AuthzModule` without `@nestjs/authorization`'s `AuthorizationModule` now fails the boot
  with an error naming the missing `AuthorizationModule.forRoot()` import, instead of Nest's
  unresolvable-dependency error on `Gate` / `AuthzGuard`.

- [#67](https://github.com/DavideCarvalho/nestjs-authz/pull/67) [`32e967f`](https://github.com/DavideCarvalho/nestjs-authz/commit/32e967ffbcd68a97e8effc77af9c16bbbafdc918) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - `PolicyIndex` no longer freezes its first discovery scan: it rescans when a module or provider
  is added (a lazy module) or a policy was not instantiated yet, so `resourcePolicies()`,
  `classAbilities()` (the Inertia ability map) and `gate.scope()` see the same policies.

- [#67](https://github.com/DavideCarvalho/nestjs-authz/pull/67) [`32e967f`](https://github.com/DavideCarvalho/nestjs-authz/commit/32e967ffbcd68a97e8effc77af9c16bbbafdc918) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - `unannotated: 'allow'`: explain the official boot error. `@nestjs/authorization` 0.1.3 recognizes only its
  own `AuthorizationGuard` when it checks at startup that each `@Can()` is enforced, so with
  `globalGuard: false` it logs "`@Can() is not enforced on …`" for the routes the global `AuthzGuard`
  enforces. `AuthzModule` now logs a line right after it that names the same handlers and says the
  error is expected in this mode. `AuthzGuard` keeps no official brand on purpose: with it the
  official check would report every route this mode lets through as denied. Documented in the
  README's migration section.

## 0.8.1

### Patch Changes

- [#66](https://github.com/DavideCarvalho/nestjs-authz/pull/66) [`d5fdd23`](https://github.com/DavideCarvalho/nestjs-authz/commit/d5fdd23a2b72ae61fae0f913f11164bc4d2df77b) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - Authorization checks within one request no longer hit the database per check. The Gate memoizes `resolveUser`, the permission set and the provider roles on the request context (keyed by the row a user names, its class or `type` plus `id`, so ORMs without an identity map share entries; a plain object without `type` is keyed by identity, so two users that only share an `id` never share an entry), and compiles the granted set once so a check is a hash lookup plus a scan of the wildcard grants. Providers can set the optional `exhaustivePermissions` flag to say `getPermissions` lists everything `hasPermission` grants; the ORM adapters do, and the MikroORM and Prisma providers now expose `getPermissions` (so persisted wildcard grants such as `posts.*` match there too). Grants changed mid-request apply from the next request.

## 0.8.0

### Minor Changes

- [#61](https://github.com/DavideCarvalho/nestjs-authz/pull/61) [`d1c719d`](https://github.com/DavideCarvalho/nestjs-authz/commit/d1c719d9ee973bc802ba8bf6854246875c4c2da9) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - Admin management operations on every RBAC store adapter (TypeORM, MikroORM, Prisma, Drizzle), with the same semantics everywhere:

  - `deleteRole(roleName): Promise<boolean>` deletes the role, its role→permission links and every user assignment of it (all tenants, all sources) in one transaction. Returns whether the role existed. Permissions are kept.
  - `syncRolePermissions(roleName, permissionNames): Promise<void>` replaces the role's permission set with exactly these names (spatie's `syncPermissions`), creating the role and permissions by name when missing.
  - `getRolePermissions(roleNames): Promise<Record<string, string[]>>` returns each role's sorted permission names without N+1 queries. Every existing requested role is a key, even with no permissions (`[]`). Roles that don't exist are absent.
  - `listRoleAssignments(filter?): Promise<UserRoleAssignment[]>` returns raw `{ userType, userId, role, source, tenantId }` rows for admin listings, ordered by `(userType, userId, role, source, tenantId)`. Filters: `role` (a name or a list), `user`, `source`, and `tenantId`. Omitting `tenantId` applies no tenant filter, `null` returns global assignments only, and a string returns only that tenant's scoped assignments, without the global ones. MikroORM and Prisma have no tenant-scoped assignments, so there a tenant id string matches nothing.
  - `removeUser(user): Promise<void>` deletes every role assignment of the user (all tenants, all sources) and, on TypeORM and Drizzle, every direct permission.

  Core's `store-kit` exports the `RoleAssignmentFilter` and `UserRoleAssignment` types, plus the `roleFilterNames` and `compareUserRoleAssignments` helpers the adapters share. The adapters now require `@dudousxd/nestjs-authz >= 0.8.0`.

## 0.7.0

### Minor Changes

- [#57](https://github.com/DavideCarvalho/nestjs-authz/pull/57) [`6de64a9`](https://github.com/DavideCarvalho/nestjs-authz/commit/6de64a94280187b28f55c4ab5ae5aabb2ef34836) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - External policy engines: a new `DecisionProvider` seam (`DECISION_PROVIDER` token) and a Cerbos adapter at `@dudousxd/nestjs-authz/cerbos`.

  - `DecisionProvider.decide(user, ability, resource)` can **allow, deny or abstain**. It runs right after the `superAdmin` hook and before the permission provider, the policy `before` hook, policies and gates. `authorize()` surfaces denials with reason `decision-provider`. It is also consulted for anonymous callers.
  - Optional `decideMany` batches `gate.allowsMany` into one engine round-trip. If the batch call fails, each item falls back to its own `decide` call.
  - Optional `planScope(user, Entity, ability)` feeds `gate.scope()` right after `superAdmin`. Returning `undefined` abstains and falls back to the permission provider or policy scope.
  - The `superAdmin` hook now receives the resource as a third argument: the checked resource, or the entity class for `gate.scope()`. This is additive.
  - `@dudousxd/nestjs-authz/cerbos`:
    - `CerbosDecisionProvider` supports per-user/per-tenant clients, batching with de-duplication and chunking, and fails closed by default.
    - `cerbosPlanToScope` maps Cerbos `PlanResources` onto the scope AST: and/or, `not` via De Morgan, eq/ne/lt/gt/le/ge/in, and null checks. Anything else is rejected, which fails closed.
    - Client types are structural, so the package has no runtime dependency on the Cerbos SDKs.

- [#58](https://github.com/DavideCarvalho/nestjs-authz/pull/58) [`8b65088`](https://github.com/DavideCarvalho/nestjs-authz/commit/8b6508804216d46384ec3a734a55b9c0ac1e48b6) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - Per-source role assignments (manual vs SSO/SCIM/…).

  Each role assignment now records a `source`, default `'manual'`. Every store adapter gains:

  - `setUserRoles(user, roleNames, { source?, tenantId? })` replaces only that source's assignments, so an SSO sync never removes a role that was granted by hand. It creates missing roles and runs in a transaction.
  - `assignRole(user, role, { source })` and `removeRole(user, role, { source })`. Without `source`, `removeRole` removes the role from every source.
  - `getRoleAssignments(user, scope?)` returns `{ role, source, tenantId }[]`.
  - `getRolesForUser` and the Gate seams still return distinct role names.

  Core's `store-kit` exports `DEFAULT_ROLE_SOURCE` and `RoleAssignment`. The adapters now require `@dudousxd/nestjs-authz >= 0.7.0`.

  **Migration**

  - **TypeORM:** `ensureAuthzSchema` / `autoCreateSchema` adds `source varchar(64) NOT NULL DEFAULT 'manual'` to `authz_user_role`, so existing rows become manual assignments. It never rewrites an existing primary key. Until you widen the key, a role can come from only one source per user, and a second-source insert is silently ignored. Widen it once:

    - PostgreSQL: `ALTER TABLE authz_user_role DROP CONSTRAINT <pk_name>, ADD PRIMARY KEY ("userType","userId","roleId","tenantId","source");`
    - MySQL (utf8mb4 needs the shorter key columns): `ALTER TABLE authz_user_role MODIFY roleId varchar(64) NOT NULL, MODIFY source varchar(64) NOT NULL DEFAULT 'manual', DROP PRIMARY KEY, ADD PRIMARY KEY (userType, userId, roleId, tenantId, source);`
    - SQLite: rebuild the table.

    New tables are created with the 5-column key, and `roleId` is now `varchar(64)` so the key fits MySQL's 3072-byte limit.

  - **MikroORM:** the column self-heals the same way. The PK does not. See the adapter README for the SQL.
  - **Prisma:** opt-in with `roleSources: true` after adding `source String @default("manual")` to `UserRole` and including it in `@@id`. See the adapter README. Without the option the adapter behaves exactly as before.
  - **Drizzle:** `createAuthzTables()` now includes the column and the widened key, so regenerate with drizzle-kit. `ensureSchema()` adds the column. See the README for the key SQL.

## 0.6.7

### Patch Changes

- fix(deps): update dependency @dudousxd/nestjs-diagnostics to v0.7.1 ([#44](https://github.com/DavideCarvalho/nestjs-authz/issues/44))

## 0.6.6

### Patch Changes

- [`94106d0`](https://github.com/DavideCarvalho/nestjs-authz/commit/94106d03fc97ffa1ed4de4e246f6a198484f07d4) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - Document what keeps the exported `VERSION` const in sync

  Comment-only change: notes above `export const VERSION` in `src/index.ts` that the
  literal is rewritten from `package.json` by `scripts/sync-version.mjs`, chained into the
  root `version-packages` script after `changeset version`. No runtime behaviour changes.

## 0.6.5

### Patch Changes

- [`f079152`](https://github.com/DavideCarvalho/nestjs-authz/commit/f079152627ed223e87fa5b701d0c6917aaa34d9d) - Support NestJS 12.

  The `@nestjs/common` / `@nestjs/core` peer ranges are already `>=10.0.0`, so they
  admit 12 unchanged. The dev/test matrix now runs on `@nestjs/*@12.0.1` (and the
  MikroORM 7 integration app with it), so v12 is covered by CI rather than merely
  allowed by the range. No source changes were needed.

## 0.6.4

### Patch Changes

- [#15](https://github.com/DavideCarvalho/nestjs-authz/pull/15) [`10fb1d1`](https://github.com/DavideCarvalho/nestjs-authz/commit/10fb1d154f4dc7a8294b366f213ec38c26a9c678) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - Ship TanStack Intent agent skills (SKILL.md) inside the package.

- [#15](https://github.com/DavideCarvalho/nestjs-authz/pull/15) [`7294ff5`](https://github.com/DavideCarvalho/nestjs-authz/commit/7294ff5c01454d9fea6d42a6c3f80eff2f00dc48) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - Fix the exported `VERSION` const shipping as `'0.0.0'`.

  The build is plain `tsc` with no version injection, and `changeset version` only bumps `package.json` — leaving the `export const VERSION` in `src/index.ts` stale, so the published dist reported `'0.0.0'`. The const is now corrected to match each package's `package.json`, and a new `scripts/sync-version.mjs` (chained into the `version-packages` script) re-syncs it on every release bump to prevent future drift. Run with `--check` to fail a build on mismatch.

## 0.6.3

### Patch Changes

- [`c4a1fe8`](https://github.com/DavideCarvalho/nestjs-authz/commit/c4a1fe876f6539446a1dec3bc241164058045bcb) - Derive authz's own DI tokens (`AUTHZ_MODULE_OPTIONS`, `RESOURCE_RESOLVER`, `RESOURCE_HYDRATOR`, `PERMISSION_PROVIDER`, `ROLE_PROVIDER`) from the `capability()` factory instead of hand-rolled `Symbol.for` strings, and add a conformance test (`assertCapabilityNaming`) that locks their canonical naming. Resolves to byte-identical symbols — fully non-breaking.

## 0.6.2

### Patch Changes

- [`437389a`](https://github.com/DavideCarvalho/nestjs-authz/commit/437389ac0a9bf76f0957fcabedee3fb66ba232e5) - Consume the `context:accessor` capability via `InjectCapability` from `@dudousxd/nestjs-diagnostics/nestjs` instead of a hand-copied `Symbol.for` magic string, and derive `CONTEXT_ACCESSOR` from the `capability()` factory. Resolves to the byte-identical global symbol — fully non-breaking; the `ModuleRef` fallback is unchanged. Bumps the `@dudousxd/nestjs-diagnostics` dependency to `^0.5.0`.

## 0.6.1

### Patch Changes

- [`61b6b92`](https://github.com/DavideCarvalho/nestjs-authz/commit/61b6b9241438b8f30811fcd17b0c0c98f08af3bf) - Internal refactors (behavior-preserving): single-source the ORM store contract (`UserRef`/`UserRefInput`/`UserAuthz`/`normalizeUserRef`) via a new `@dudousxd/nestjs-authz/store-kit` subpath that the typeorm/prisma/mikro-orm adapters re-export under their public names, so the definition can't drift across them. Also single-source the grant preamble and the SQL identifier guard in the core store path.

## 0.6.0

### Minor Changes

- [#9](https://github.com/DavideCarvalho/nestjs-authz/pull/9) [`07d01de`](https://github.com/DavideCarvalho/nestjs-authz/commit/07d01de286e7dfcae5fbeb10b7e8d48533214087) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - Ecosystem improvements across the authz packages.

  ### Permissions

  - **Wildcard / hierarchical permissions.** Permission strings now support wildcard
    and hierarchical matching (e.g. `posts:*` or `posts:read:*`), so a single granted
    permission can authorize a family of related actions instead of enumerating each one.

  ### Authorization decisions

  - **Deny reason / message surfaced on `ForbiddenException`.** When a check fails, the
    reason for the denial is propagated onto the thrown `ForbiddenException`, making it
    possible to return a meaningful message to the caller and to debug authorization
    failures.
  - **Gate `after` hook.** The Gate now exposes an `after` hook that runs once a decision
    has been made, enabling cross-cutting concerns such as auditing, logging, and metrics.

  ### Batch authorization

  - **`allowsMany`** for evaluating multiple permission checks in a single call.
  - **Batch `/authz/can` endpoint** so clients can resolve many checks in one round trip.
  - **`createCanBatch`** client helper that batches `can` calls transparently.

  ### Performance

  - **Request-scoped permission cache.** Permissions resolved during a request are cached
    for the lifetime of that request, avoiding repeated lookups on the hot path.

  ### RBAC adapters (TypeORM)

  - **Direct user permissions** granted to a user independent of their roles.
  - **Tenant-scoped roles** so the same role can be assigned per tenant in multi-tenant
    deployments.

  ### Query scoping / policy filter (ABAC)

  - **ORM-neutral constraint AST.** Policies can produce a portable constraint
    representation describing which rows a subject may access.
  - **Per-ORM application.** The constraint AST is translated and applied for
    **TypeORM**, **MikroORM**, and **Prisma**, giving ABAC-style query scoping that
    filters data at the database layer regardless of the ORM in use.

  ### Testing

  - **New `@dudousxd/nestjs-authz-testing` package** with fakes and helpers for testing
    authorization in consumer applications.
  - **Postgres / MySQL testcontainers + contract tests** so the ORM stores are verified
    against real database engines, and a shared contract suite keeps the adapters
    behaviorally consistent.

  ### Housekeeping

  - **Packaging hygiene** across the published packages.

## 0.5.1

### Patch Changes

- [`b91713f`](https://github.com/DavideCarvalho/nestjs-authz/commit/b91713f2a7989d1630302b19feda14e381136532) - perf: memoize per-check work in the authorization path — cache the three `ModuleRef` seam resolutions (permission/context/role) so the `strict: false` container scan runs at most once per seam instead of per check, and cache `PolicyRegistry.classAbilities()` (invalidated on `register()`).

## 0.5.0

### Minor Changes

- [#6](https://github.com/DavideCarvalho/nestjs-authz/pull/6) [`abfa92d`](https://github.com/DavideCarvalho/nestjs-authz/commit/abfa92d5d647aad89a3b7f34d2bee27f6372487c) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - Emit authorization decisions on the standard `aviary:authz:decision` channel via
  `@dudousxd/nestjs-diagnostics` (`emit('authz', 'decision', payload)`), instead of
  the bespoke `nestjs-authz:decision` channel. The decision payload shape
  (`AuthzDecisionDiagnostic`, `v: 1`) is unchanged — it now travels inside the
  standard envelope (`{ ts, lib, event, traceId?, payload }`), with `traceId`
  auto-filled from the optional `@dudousxd/nestjs-context` accessor when present.

  Any subscriber that records decisions should now subscribe to
  `aviary:authz:decision` and read `envelope.payload`. The generic
  `@dudousxd/nestjs-diagnostics-telescope` watcher captures these automatically — no
  authz-specific watcher needed.

  BREAKING (pre-1.0): the `AUTHZ_DECISION_CHANNEL` constant is removed (the channel
  name is now derived via `@dudousxd/nestjs-diagnostics`' `channelName('authz',
'decision')`). The dedicated `@dudousxd/nestjs-authz-telescope` package is retired
  in favor of the generic diagnostics watcher.

## 0.4.0

### Minor Changes

- [#4](https://github.com/DavideCarvalho/nestjs-authz/pull/4) [`8b7711d`](https://github.com/DavideCarvalho/nestjs-authz/commit/8b7711d11bdb25b3407fea742f6c1158afb36296) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - Add `resourceLoaders` to `AuthzModule.forRoot`/`forRootAsync` options — a map keyed by
  the resource `type` name (e.g. `{ Post: (id) => postRepo.findOneBy({ id: Number(id) }) }`).
  Closes the per-instance gap in the opt-in `POST /authz/can` fallback endpoint: when a loader
  is registered for `resource.type`, the endpoint rehydrates the client's `{ type, id }` shim
  into the REAL entity before authorizing, so an instance-bound `@Policy` matches by constructor
  and its method decides correctly. A loader returning nullish is treated as "not found" (deny).
  Types without a loader keep the prior class-level / ad-hoc-only behavior. Opt-in and additive:
  unset → endpoint behavior unchanged. Also exposes a `RESOURCE_HYDRATOR` token and the
  `ResourceLoader`/`ResourceLoaderMap` types.

## 0.3.0

### Minor Changes

- [#2](https://github.com/DavideCarvalho/nestjs-authz/pull/2) [`2ecb0f4`](https://github.com/DavideCarvalho/nestjs-authz/commit/2ecb0f46342fa4527fc01f1097720f2e7bcf9aa7) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - Add coarse, role-based authorization alongside the granular ability checks.

  - **`@Roles('admin', 'teacher')` + `RolesGuard`**: a route is allowed when the current
    user holds ANY of the listed roles. Registered as an `APP_GUARD` by `AuthzModule`
    (inert on un-annotated routes), it resolves the current user exactly as the `Gate`
    does and denies an unauthenticated request by default.
  - **`Gate.hasRole(role)` / `Gate.hasAnyRole(roles[])`** (and `gate.forUser(user).hasRole(...)`),
    async, resolving the user's effective roles and testing membership.
  - **Pluggable role source, two layers (unioned):**
    1. A default `RoleResolver` that reads roles off the user object — `user.roles`
       (`string[]`) OR `user.role` (`string | string[]`), normalized to a `string[]`.
       This makes role checks work with ZERO RBAC tables. Override via
       `AuthzModule.forRoot({ resolveRoles })`.
    2. An OPTIONAL `ROLE_PROVIDER` seam (`Symbol.for('@dudousxd/nestjs-authz:role-provider')`,
       consulted with `@Optional()`) — mirroring `PERMISSION_PROVIDER` — so an RBAC adapter
       can supply roles from a store. When both yield roles, the Gate unions them; when
       neither does, the check denies.

  Exports the `Roles` decorator, `RolesGuard`, `RoleResolver`, `defaultRoleResolver`,
  `ROLE_PROVIDER`, `ROLES_METADATA`, and a `RoleProvider` interface. Purely additive — the
  existing permission-provider / can-endpoint / diagnostics behavior is unchanged.

### Patch Changes

- [#2](https://github.com/DavideCarvalho/nestjs-authz/pull/2) [`2ecb0f4`](https://github.com/DavideCarvalho/nestjs-authz/commit/2ecb0f46342fa4527fc01f1097720f2e7bcf9aa7) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - Add `@dudousxd/nestjs-authz-inertia`: a 3-tier Inertia integration that lets client `can(...)`
  checks resolve **without a network request** (the Laravel/Inertia model).

  - **Tier 1 — shared props (no request):** `AuthzInertiaModule` (a global interceptor that calls
    `req.inertia.share(...)`) or `createAuthzShare(gate, policyRegistry)` (a factory for
    `InertiaModule.forRoot({ share })`) resolves the current user's class-level abilities — all
    ad-hoc gates + class-level `@Policy` methods — into `props.auth.can` via direct in-process
    `gate.allows(...)` calls.
  - **Tier 2 — per-resource map (no request):** `authorizeResource(gate, instance, abilities)`
    returns a `{ update, delete }` map a controller attaches to a serialized resource.
  - **Tier 3 — fallback endpoint (last resort):** consumes core's opt-in `POST /authz/can`.
  - **Framework-neutral client** (`@dudousxd/nestjs-authz-inertia/client`): an `AbilityStore`,
    `hydrateFromInertiaProps` / `hydrateResource`, and a `createCan` resolver that reads hydrated
    decisions synchronously (no fetch on a cache hit) and only falls back (fetch the endpoint, or
    deny) when the ability/resource is unknown.
  - **Denial filter (`AuthzDenialFilter`):** `AuthzInertiaModule.forRoot` also registers a global
    `APP_FILTER` that converts `@Roles`/`@Can` denials (`ForbiddenException`) into a friendly 303
    redirect on Inertia requests (`X-Inertia` header) — `/login` when unauthenticated, `/403` when
    authenticated-but-forbidden (auth-state read from the optional `CONTEXT_ACCESSOR`). Non-Inertia
    (REST) requests are rethrown and keep the normal 403 JSON. Configurable via
    `forRoot({ denial: { loginUrl, forbiddenUrl, enabled, handler } })` (`enabled: false` opts out;
    `handler(exception, host)` is a full escape hatch). Targets pass the same open-redirect guard
    nestjs-inertia uses, falling back to a safe default if unsafe.

  `@dudousxd/nestjs-authz` (patch): add an opt-in `POST /authz/can` fallback controller behind
  `AuthzModule.forRoot({ canEndpoint: true })` (default off; accepts a custom path string). It runs
  `gate.allows(ability, resource?)` for the current context user and returns `{ allowed }`, failing
  closed for unresolved abilities. Also exposes `Gate.gateNames()` and `PolicyRegistry.classAbilities()`
  so integrations can enumerate a user's class-level abilities.

- [#2](https://github.com/DavideCarvalho/nestjs-authz/pull/2) [`2ecb0f4`](https://github.com/DavideCarvalho/nestjs-authz/commit/2ecb0f46342fa4527fc01f1097720f2e7bcf9aa7) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - Add `@dudousxd/nestjs-authz-telescope`: a `@dudousxd/nestjs-telescope` extension that records every
  authorization decision the `Gate` reaches (ability, allow/deny, the reason it was decided, the user
  and the resource) as an `authorization` Telescope entry plus an "Authorization" dashboard page (a
  top-N of denied abilities and a table of recent decisions) — so a 403 is debuggable. The extension's
  `AuthorizationWatcher` subscribes to the new `nestjs-authz:decision` diagnostics channel; nothing is
  emitted (and nothing recorded) when no observer is listening.

  The core `Gate` now publishes each decision on a dependency-free `node:diagnostics_channel`
  (`nestjs-authz:decision`, exported as `AUTHZ_DECISION_CHANNEL`) after a verdict is reached. The
  emission is gated on `channel.hasSubscribers` and fully guarded, so it is zero-overhead with no
  subscriber and can never affect a check. No existing behavior changes.

## 0.2.0

### Minor Changes

- [`51d2fbc`](https://github.com/DavideCarvalho/nestjs-authz/commit/51d2fbc6b966c101a6ff0675c42843f040e02703) - Initial release: Laravel-style authorization for NestJS — gates, `@Policy`/`@Can`, the `Gate` service, a default `:id` resource resolver, `before`/`superAdmin` hooks, optional `nestjs-context` current-user with `resolveUser` hydration, and a `PERMISSION_PROVIDER` seam. The `@dudousxd/nestjs-authz-typeorm` adapter adds opt-in RBAC persistence (roles/permissions store, dialect-correct SQL, identifier allowlist, non-destructive schema auto-manage).
