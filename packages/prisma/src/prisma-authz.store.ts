import { randomUUID } from 'node:crypto';
import { assertSafeIdentifier } from '@dudousxd/nestjs-authz';
import {
  compareUserRoleAssignments,
  DEFAULT_ROLE_SOURCE,
  normalizeUserRef,
  type RoleAssignment,
  type RoleAssignmentFilter,
  roleFilterNames,
  type UserAuthz,
  type UserRef,
  type UserRoleAssignment,
} from '@dudousxd/nestjs-authz/store-kit';
import { changesGrants } from './grants-cache.js';
import {
  PRISMA_AUTHZ_STORE_OPTIONS,
  PRISMA_CLIENT,
  type PrismaAuthzClientLike,
  type PrismaAuthzStoreOptions,
} from './prisma-client.js';

// These types appear in this store's public method signatures, so the package exports them
// next to the store. They are defined once in core's store-kit.
export type { RoleAssignment, RoleAssignmentFilter, UserAuthz, UserRoleAssignment };

/**
 * Optional tenant scope for a query. Omitted → the GLOBAL scope (only global assignments; a
 * tenant-scoped role never leaks into an unscoped check). With a `tenantId`, global assignments
 * AND that tenant's apply. Needs `tenantScoped: true`; without it every assignment is global.
 */
export interface TenantScope {
  tenantId?: string;
}

/**
 * Assignment source (default `'manual'`, needs `roleSources: true`) and tenant (needs
 * `tenantScoped: true`) for role mutations — see `setUserRoles`.
 */
export interface RoleSourceOptions extends TenantScope {
  source?: string;
}

/** The tenant id of a GLOBAL role assignment (applies in every tenant). */
export const GLOBAL_TENANT = '';

// Optional Nest DI decorators — declared structurally so this package does not need a
// hard runtime dependency on @nestjs/common for the POJO store (the module supplies the
// real Inject token). The store is usable as a plain POJO: `new PrismaAuthzStore(client)`.
import { Inject, Injectable, Optional } from '@nestjs/common';

/**
 * Prisma-backed RBAC store. Receives the app-owned Prisma client via the
 * {@link PRISMA_CLIENT} DI token — NO internal connection ownership, NO `@prisma/client`
 * import (it consumes the structural {@link PrismaAuthzClientLike}).
 *
 * Same method surface as the TypeORM/MikroORM adapters. The user is referenced BY ID ONLY
 * — this package never owns a users table.
 */
@Injectable()
export class PrismaAuthzStore {
  constructor(
    @Inject(PRISMA_CLIENT)
    private readonly client: PrismaAuthzClientLike,
    @Optional()
    @Inject(PRISMA_AUTHZ_STORE_OPTIONS)
    private readonly options: PrismaAuthzStoreOptions = {},
  ) {
    const schema = options?.schema;
    if (schema !== undefined) {
      assertSafeIdentifier(schema, 'schema name');
      if (schema.length > 63) {
        throw new Error(`Schema name ${JSON.stringify(schema)} is longer than 63 characters.`);
      }
      // A real PrismaClient knows its provider; a structural client may not say.
      const provider = (client as { _activeProvider?: unknown })._activeProvider;
      if (typeof provider === 'string' && provider !== 'postgresql' && provider !== 'postgres') {
        throw new Error(
          `PrismaAuthzStore: \`schema: '${schema}'\` needs Postgres. Prisma has no @@schema on ${provider}; remove \`schema\`.`,
        );
      }
    }
  }

  /** `"schema"."table"` with the `schema` option, else the bare quoted table (as before). */
  private table(name: string): string {
    const schema = this.options?.schema;
    return schema === undefined ? `"${name}"` : `"${schema}"."${name}"`;
  }

  /**
   * The `source` filter/value for an assignment: `{ source }` when per-source assignments are on,
   * `{}` otherwise (legacy schema without the column) — where a non-default source is an error.
   */
  private sourceField(source: string | undefined): { source?: string } {
    if (this.options?.roleSources) return { source: source ?? DEFAULT_ROLE_SOURCE };
    if (source !== undefined && source !== DEFAULT_ROLE_SOURCE) {
      throw new Error(
        `PrismaAuthzStore: role source "${source}" needs per-source assignments — add \`source String @default("manual")\` to the UserRole model (in its @@id) and construct the store with { roleSources: true }.`,
      );
    }
    return {};
  }

  /** The `tenantId` value of a written assignment (`{}` without `tenantScoped`). */
  private tenantField(tenantId: string | undefined): { tenantId?: string } {
    if (this.options?.tenantScoped) return { tenantId: tenantId ?? GLOBAL_TENANT };
    if (tenantId !== undefined && tenantId !== GLOBAL_TENANT) {
      throw new Error(
        `PrismaAuthzStore: a tenant-scoped role assignment needs \`tenantId String @default("")\` on the UserRole model (in its @@id) and the store built with { tenantScoped: true }.`,
      );
    }
    return {};
  }

  /** Assignments visible in a scope: global ones, plus the tenant's own when one is given. */
  private tenantWhere(scope: TenantScope | undefined): Record<string, unknown> {
    if (!this.options?.tenantScoped) return {};
    const tenantId = scope?.tenantId ?? GLOBAL_TENANT;
    return tenantId === GLOBAL_TENANT
      ? { tenantId: GLOBAL_TENANT }
      : { tenantId: { in: [GLOBAL_TENANT, tenantId] } };
  }

  /** The public `tenantId` of a stored row: `null` for a global assignment. */
  private static rowTenant(row: { tenantId?: unknown }): string | null {
    const value = row.tenantId as string | undefined | null;
    return value === undefined || value === null || value === GLOBAL_TENANT ? null : value;
  }

  /** @internal What the caches over this store listen on: shared by every store on this connection. */
  grantsSource(): object {
    return this.client;
  }

  /**
   * No-op: Prisma is schema-first / consumer-managed. Declare the RBAC models in your
   * `schema.prisma` (see {@link PrismaAuthzClientLike}) and apply them with
   * `prisma migrate` / `prisma db push` — this adapter never runs DDL. Present for parity
   * with the other adapters' store surface.
   */
  async ensureSchema(): Promise<void> {
    // Intentionally empty — see the doc comment.
  }

  // --- roles & permissions (idempotent upserts by name) ---

  /** Create the role if absent; returns its id. Idempotent and race-tolerant. */
  async createRole(name: string): Promise<string> {
    const existing = await this.findRoleId(name);
    if (existing) return existing;
    try {
      const row = await this.client.role.create({
        data: { id: randomUUID(), name, guard: null, createdAt: new Date() },
      });
      return row.id as string;
    } catch {
      // A concurrent insert won the race on the unique `name`; re-read.
      const id = await this.findRoleId(name);
      if (!id) throw new Error(`Failed to create or resolve role "${name}".`);
      return id;
    }
  }

  /** Create the permission if absent; returns its id. Idempotent and race-tolerant. */
  async createPermission(name: string): Promise<string> {
    const existing = await this.findPermissionId(name);
    if (existing) return existing;
    try {
      const row = await this.client.permission.create({
        data: { id: randomUUID(), name, guard: null, createdAt: new Date() },
      });
      return row.id as string;
    } catch {
      const id = await this.findPermissionId(name);
      if (!id) throw new Error(`Failed to create or resolve permission "${name}".`);
      return id;
    }
  }

  private async findRoleId(name: string): Promise<string | undefined> {
    const row = await this.client.role.findFirst({ where: { name } });
    return row?.id as string | undefined;
  }

  private async findPermissionId(name: string): Promise<string | undefined> {
    const row = await this.client.permission.findFirst({ where: { name } });
    return row?.id as string | undefined;
  }

  // --- role ↔ permission ---

  /** Grant a permission to a role (creating both by name if needed). Idempotent. */
  @changesGrants('everyone')
  async givePermissionToRole(roleName: string, permissionName: string): Promise<void> {
    const roleId = await this.createRole(roleName);
    const permissionId = await this.createPermission(permissionName);
    const existing = await this.client.rolePermission.findFirst({
      where: { roleId, permissionId },
    });
    if (existing) return;
    await this.client.rolePermission.create({ data: { roleId, permissionId } });
  }

  /** Revoke a permission from a role. No-op if either is absent or not linked. */
  @changesGrants('everyone')
  async revokePermissionFromRole(roleName: string, permissionName: string): Promise<void> {
    const roleId = await this.findRoleId(roleName);
    const permissionId = await this.findPermissionId(permissionName);
    if (!roleId || !permissionId) return;
    await this.client.rolePermission.deleteMany({ where: { roleId, permissionId } });
  }

  /** Run `fn` in an interactive transaction when the client has `$transaction`, else directly. */
  private async inTransaction<T>(fn: (client: PrismaAuthzClientLike) => Promise<T>): Promise<T> {
    if (typeof this.client.$transaction === 'function') {
      return (await this.client.$transaction((tx: PrismaAuthzClientLike) => fn(tx))) as T;
    }
    return fn(this.client);
  }

  /**
   * Delete a role together with its role→permission links and EVERY user assignment of it (all
   * sources). Returns whether the role existed. The permissions themselves are kept. Atomic when
   * the client has `$transaction`.
   */
  @changesGrants('everyone')
  async deleteRole(roleName: string): Promise<boolean> {
    return this.inTransaction(async (client) => {
      const role = await client.role.findFirst({ where: { name: roleName } });
      const roleId = role?.id as string | undefined;
      if (!roleId) return false;
      await client.userRole.deleteMany({ where: { roleId } });
      await client.rolePermission.deleteMany({ where: { roleId } });
      await client.role.deleteMany({ where: { id: roleId } });
      return true;
    });
  }

  /**
   * REPLACE the role's permission set with exactly `permissionNames` (spatie's
   * `syncPermissions`): links not in the list are removed, missing ones added. The role and the
   * permissions are created by name when missing (idempotently, before the swap); the delete +
   * re-insert of the links is atomic when the client has `$transaction`. An empty list leaves
   * the role with no permissions.
   */
  @changesGrants('everyone')
  async syncRolePermissions(roleName: string, permissionNames: readonly string[]): Promise<void> {
    const roleId = await this.createRole(roleName);
    const permissionIds: string[] = [];
    for (const name of new Set(permissionNames)) {
      permissionIds.push(await this.createPermission(name));
    }
    await this.inTransaction(async (client) => {
      await client.rolePermission.deleteMany({ where: { roleId } });
      for (const permissionId of permissionIds) {
        await client.rolePermission.create({ data: { roleId, permissionId } });
      }
    });
  }

  /**
   * The permission names of each named role, in a fixed number of queries (three, whatever the
   * number of roles — no N+1). Every EXISTING requested role is a key (mapped to `[]` when it
   * has no permissions); roles that don't exist are ABSENT from the result. Names are sorted.
   */
  async getRolePermissions(roleNames: readonly string[]): Promise<Record<string, string[]>> {
    const names = [...new Set(roleNames)];
    const out: Record<string, string[]> = {};
    if (names.length === 0) return out;
    const roles = await this.client.role.findMany({ where: { name: { in: names } } });
    if (roles.length === 0) return out;
    const nameByRoleId = new Map(roles.map((r) => [r.id as string, r.name as string]));
    for (const name of nameByRoleId.values()) out[name] = [];
    const links = await this.client.rolePermission.findMany({
      where: { roleId: { in: [...nameByRoleId.keys()] } },
    });
    if (links.length === 0) return out;
    const permissions = await this.client.permission.findMany({
      where: { id: { in: [...new Set(links.map((l) => l.permissionId as string))] } },
    });
    const permissionName = new Map(permissions.map((p) => [p.id as string, p.name as string]));
    for (const link of links) {
      const role = nameByRoleId.get(link.roleId as string);
      const permission = permissionName.get(link.permissionId as string);
      if (role !== undefined && permission !== undefined) out[role]?.push(permission);
    }
    for (const list of Object.values(out)) list.sort();
    return out;
  }

  // --- user ↔ role ---

  /**
   * Assign a role to a user (creating the role by name if needed). Idempotent. `{ source }`
   * (default `'manual'`) needs `roleSources: true`.
   */
  @changesGrants('user')
  async assignRole(user: UserRef, roleName: string, opts?: RoleSourceOptions): Promise<void> {
    const { type, id } = normalizeUserRef(user);
    const source = this.sourceField(opts?.source);
    const tenant = this.tenantField(opts?.tenantId);
    const roleId = await this.createRole(roleName);
    const existing = await this.client.userRole.findFirst({
      where: { userType: type, userId: id, roleId, ...source, ...tenant },
    });
    if (existing) return;
    await this.client.userRole.create({
      data: { userType: type, userId: id, roleId, ...source, ...tenant },
    });
  }

  /**
   * Remove a role from a user. No-op if the role or assignment is absent. With `{ source }` only
   * that source's assignment goes; without it, the role is removed from every source. With
   * `tenantScoped`, `{ tenantId }` removes the assignment in that tenant and omitting it removes
   * the global one.
   */
  @changesGrants('user')
  async removeRole(user: UserRef, roleName: string, opts?: RoleSourceOptions): Promise<void> {
    const { type, id } = normalizeUserRef(user);
    const source = opts?.source === undefined ? {} : this.sourceField(opts.source);
    if (
      !this.options?.tenantScoped &&
      opts?.tenantId !== undefined &&
      opts.tenantId !== GLOBAL_TENANT
    ) {
      return; // no tenant column: there is no tenant-scoped assignment to remove
    }
    const tenant = this.tenantField(opts?.tenantId);
    const roleId = await this.findRoleId(roleName);
    if (!roleId) return;
    await this.client.userRole.deleteMany({
      where: { userType: type, userId: id, roleId, ...source, ...tenant },
    });
  }

  /**
   * REPLACE the user's role assignments of ONE source (default `'manual'`) with exactly
   * `roleNames` — e.g. an SSO/SCIM sync calls `setUserRoles(user, mappedRoles, { source: 'sso' })`
   * on every login; other sources' assignments are untouched. Roles are created by name when
   * missing. Atomic when the client has `$transaction`. Without `roleSources: true` there is only
   * one (implicit manual) source, so this replaces ALL of the user's roles. With `tenantScoped` it
   * replaces the assignments of one tenant (`{ tenantId }`), or the global ones when omitted.
   */
  @changesGrants('user')
  async setUserRoles(
    user: UserRef,
    roleNames: readonly string[],
    opts?: RoleSourceOptions,
  ): Promise<void> {
    const { type, id } = normalizeUserRef(user);
    const source = this.sourceField(opts?.source);
    const tenant = this.tenantField(opts?.tenantId);
    const roleIds: string[] = [];
    for (const name of new Set(roleNames)) roleIds.push(await this.createRole(name));
    const replace = async (client: PrismaAuthzClientLike) => {
      await client.userRole.deleteMany({
        where: { userType: type, userId: id, ...source, ...tenant },
      });
      for (const roleId of roleIds) {
        await client.userRole.create({
          data: { userType: type, userId: id, roleId, ...source, ...tenant },
        });
      }
    };
    await this.inTransaction(replace);
  }

  /**
   * Every role assignment of a user visible in a tenant scope (global ones always; the tenant's
   * own with `{ tenantId }`), one entry per `(role, source, tenant)`.
   */
  async getRoleAssignments(user: UserRef, scope?: TenantScope): Promise<RoleAssignment[]> {
    const { type, id } = normalizeUserRef(user);
    const assignments = await this.client.userRole.findMany({
      where: { userType: type, userId: id, ...this.tenantWhere(scope) },
    });
    if (assignments.length === 0) return [];
    const roles = await this.client.role.findMany({
      where: { id: { in: [...new Set(assignments.map((a) => a.roleId as string))] } },
    });
    const nameById = new Map(roles.map((r) => [r.id as string, r.name as string]));
    return assignments
      .filter((a) => nameById.has(a.roleId as string))
      .map((a) => ({
        role: nameById.get(a.roleId as string) as string,
        source: (a.source as string | undefined) ?? DEFAULT_ROLE_SOURCE,
        tenantId: PrismaAuthzStore.rowTenant(a),
      }))
      .sort(
        (a, b) =>
          a.role.localeCompare(b.role) ||
          a.source.localeCompare(b.source) ||
          (a.tenantId ?? '').localeCompare(b.tenantId ?? ''),
      );
  }

  /**
   * Raw role-assignment rows for admin listings — e.g. who holds a role (`{ role: 'admin' }`) or
   * a user's assignments with their sources (`{ user }`). `role` accepts one name or a list;
   * `user` and `source` narrow further. Ordered by `(userType, userId, role, source)`.
   *
   * `tenantId`: omitted = no tenant filter; `null` = global assignments only; a string = exactly
   * that tenant's scoped assignments. Without `tenantScoped: true` every row is global
   * (`tenantId: null`), so a tenant id string matches nothing.
   * Without `roleSources: true` every row is `'manual'`, so another `source` matches nothing.
   */
  async listRoleAssignments(filter: RoleAssignmentFilter = {}): Promise<UserRoleAssignment[]> {
    const where: Record<string, unknown> = {};
    if (filter.tenantId !== undefined) {
      if (this.options?.tenantScoped) where.tenantId = filter.tenantId ?? GLOBAL_TENANT;
      else if (filter.tenantId !== null) return [];
    }
    if (filter.source !== undefined) {
      if (this.options?.roleSources) where.source = filter.source;
      else if (filter.source !== DEFAULT_ROLE_SOURCE) return [];
    }
    const roleNames = roleFilterNames(filter.role);
    if (roleNames !== undefined) {
      if (roleNames.length === 0) return [];
      const roles = await this.client.role.findMany({ where: { name: { in: roleNames } } });
      if (roles.length === 0) return [];
      where.roleId = { in: roles.map((r) => r.id as string) };
    }
    if (filter.user !== undefined) {
      const { type, id } = normalizeUserRef(filter.user);
      where.userType = type;
      where.userId = id;
    }
    const assignments = await this.client.userRole.findMany({ where });
    if (assignments.length === 0) return [];
    const roles = await this.client.role.findMany({
      where: { id: { in: [...new Set(assignments.map((a) => a.roleId as string))] } },
    });
    const nameById = new Map(roles.map((r) => [r.id as string, r.name as string]));
    return assignments
      .filter((a) => nameById.has(a.roleId as string))
      .map((a) => ({
        userType: a.userType as string,
        userId: a.userId as string,
        role: nameById.get(a.roleId as string) as string,
        source: (a.source as string | undefined) ?? DEFAULT_ROLE_SOURCE,
        tenantId: PrismaAuthzStore.rowTenant(a),
      }))
      .sort(compareUserRoleAssignments);
  }

  /**
   * Delete every role assignment of the user (all sources) — e.g. when the account is deleted.
   * Roles and permissions are kept. (This adapter has no direct user permissions.)
   */
  @changesGrants('user')
  async removeUser(user: UserRef): Promise<void> {
    const { type, id } = normalizeUserRef(user);
    await this.client.userRole.deleteMany({ where: { userType: type, userId: id } });
  }

  // --- queries ---

  /** The role names a user holds, in a tenant scope (see {@link TenantScope}). */
  async getRolesForUser(user: UserRef, scope?: TenantScope): Promise<string[]> {
    const { type, id } = normalizeUserRef(user);
    const client = this.client;
    if (typeof client.$queryRawUnsafe === 'function') {
      try {
        const values: string[] = [type, id];
        let tenantSql = '';
        if (this.options?.tenantScoped) {
          values.push(GLOBAL_TENANT, scope?.tenantId ?? GLOBAL_TENANT);
          tenantSql = ' AND ur."tenantId" IN ($3, $4)';
        }
        const rows = await client.$queryRawUnsafe<Array<{ name: string }>>(
          `SELECT DISTINCT r."name" AS name FROM ${this.table('authz_user_role')} ur ` +
            `JOIN ${this.table('authz_roles')} r ON r."id" = ur."roleId" ` +
            `WHERE ur."userType" = $1 AND ur."userId" = $2${tenantSql}`,
          ...values,
        );
        return rows.map((row) => row.name);
      } catch {
        // Custom `@@map` names or another dialect: the model delegates below still answer.
      }
    }
    const assignments = await client.userRole.findMany({
      where: { userType: type, userId: id, ...this.tenantWhere(scope) },
    });
    if (assignments.length === 0) return [];
    const roleIds = [...new Set(assignments.map((a) => a.roleId as string))];
    const roles = await this.client.role.findMany({ where: { id: { in: roleIds } } });
    return roles.map((r) => r.name as string);
  }

  /**
   * The flattened, distinct permission names a user has via their roles.
   *
   * Contract: returns the FULL deduped set of granted permission NAMES — including
   * wildcard grants such as `posts.*`. This is NOT an existence check; callers
   * ({@link userHasPermission}, {@link getUserAuthz}) depend on the complete set.
   *
   * Fast path: when the injected client exposes `$queryRaw`, assemble the set in a
   * SINGLE database round-trip via one JOIN (3 round-trips → 1). On ANY failure
   * (custom `@@map` table names, non-Postgres identifier quoting, etc.) it degrades to {@link getPermissionsViaDelegates}, so correctness
   * is preserved everywhere and only the common (Postgres + documented schema) case
   * gets the speedup.
   */
  async getPermissionsForUser(user: UserRef, scope?: TenantScope): Promise<string[]> {
    const { type, id } = normalizeUserRef(user);

    // Call `$queryRaw` as a method ON the client, never detached: the real
    // `PrismaClient.$queryRaw` reads `this`, so an unbound reference throws and would
    // silently send every check down the slow path.
    const client = this.client;
    if (this.options?.schema !== undefined) {
      // A tagged template cannot name the schema: use the string form, values still bound.
      if (typeof client.$queryRawUnsafe !== 'function') {
        return this.getPermissionsViaDelegates(type, id, scope);
      }
      try {
        const values: string[] = [type, id];
        let tenantSql = '';
        if (this.options.tenantScoped) {
          values.push(GLOBAL_TENANT, scope?.tenantId ?? GLOBAL_TENANT);
          tenantSql = ' AND ur."tenantId" IN ($3, $4)';
        }
        const rows = await client.$queryRawUnsafe<Array<{ name: string }>>(
          `SELECT DISTINCT p."name" AS name FROM ${this.table('authz_permissions')} p ` +
            `JOIN ${this.table('authz_role_permission')} rp ON rp."permissionId" = p."id" ` +
            `JOIN ${this.table('authz_user_role')} ur ON ur."roleId" = rp."roleId" ` +
            `WHERE ur."userType" = $1 AND ur."userId" = $2${tenantSql}`,
          ...values,
        );
        return [...new Set(rows.map((r) => r.name))];
      } catch {
        return this.getPermissionsViaDelegates(type, id, scope);
      }
    }
    if (typeof client.$queryRaw === 'function') {
      try {
        // Single JOIN across the three documented `@@map` tables. Identifiers are
        // literal + double-quoted (Postgres); the user `${type}`/`${id}` VALUES go
        // through the tagged template as BOUND params — never string-concatenated.
        const rows = this.options?.tenantScoped
          ? await client.$queryRaw<Array<{ name: string }>>`
          SELECT DISTINCT p."name" AS name
          FROM "authz_permissions" p
          JOIN "authz_role_permission" rp ON rp."permissionId" = p."id"
          JOIN "authz_user_role" ur ON ur."roleId" = rp."roleId"
          WHERE ur."userType" = ${type} AND ur."userId" = ${id}
            AND ur."tenantId" IN (${GLOBAL_TENANT}, ${scope?.tenantId ?? GLOBAL_TENANT})
        `
          : await client.$queryRaw<Array<{ name: string }>>`
          SELECT DISTINCT p."name" AS name
          FROM "authz_permissions" p
          JOIN "authz_role_permission" rp ON rp."permissionId" = p."id"
          JOIN "authz_user_role" ur ON ur."roleId" = rp."roleId"
          WHERE ur."userType" = ${type} AND ur."userId" = ${id}
        `;
        return [...new Set(rows.map((r) => r.name))];
      } catch {
        // Raw path unsupported for this client/schema/dialect — fall back below.
        return this.getPermissionsViaDelegates(type, id, scope);
      }
    }

    return this.getPermissionsViaDelegates(type, id, scope);
  }

  /**
   * The original three-query implementation (userRole → rolePermission → permission),
   * returning the same deduped permission-name set as {@link getPermissionsForUser}.
   * Used directly when `$queryRaw` is unavailable, and as the fallback when the raw
   * fast path throws.
   */
  private async getPermissionsViaDelegates(
    type: string,
    id: string,
    scope: TenantScope | undefined,
  ): Promise<string[]> {
    const assignments = await this.client.userRole.findMany({
      where: { userType: type, userId: id, ...this.tenantWhere(scope) },
    });
    if (assignments.length === 0) return [];
    const roleIds = assignments.map((a) => a.roleId as string);
    const links = await this.client.rolePermission.findMany({
      where: { roleId: { in: roleIds } },
    });
    if (links.length === 0) return [];
    const permissionIds = [...new Set(links.map((l) => l.permissionId as string))];
    const permissions = await this.client.permission.findMany({
      where: { id: { in: permissionIds } },
    });
    return [...new Set(permissions.map((p) => p.name as string))];
  }

  /** A user's roles + effective permissions in one shot, in a tenant scope. */
  async getUserAuthz(user: UserRef, scope?: TenantScope): Promise<UserAuthz> {
    const [roles, permissions] = await Promise.all([
      this.getRolesForUser(user, scope),
      this.getPermissionsForUser(user, scope),
    ]);
    return { roles, permissions };
  }

  /** True when the user holds `permission` through any of their roles, in a tenant scope. */
  async userHasPermission(
    user: UserRef,
    permission: string,
    scope?: TenantScope,
  ): Promise<boolean> {
    const permissions = await this.getPermissionsForUser(user, scope);
    return permissions.includes(permission);
  }
}
