import 'reflect-metadata';
import { AsyncLocalStorage } from 'node:async_hooks';
import { AuthzModule, CONTEXT_ACCESSOR, Gate, runInTenantScope } from '@dudousxd/nestjs-authz';
import { AuthorizationModule } from '@nestjs/authorization';
import type { DynamicModule, Type } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

/**
 * Behaviour every store adapter shares, run by each adapter's own spec against its real store:
 * a tenant switch inside one request never reuses the previous tenant's grants, and the opt-in
 * cross-request cache never outlives a revocation nor crosses tenants.
 */

export type User = { type: string; id: string | number };

/** The slice of the four stores this contract drives. */
export interface ContractStore {
  givePermissionToRole(role: string, permission: string): Promise<void>;
  assignRole(user: User, role: string, scope?: { tenantId?: string }): Promise<void>;
  removeRole(user: User, role: string, scope?: { tenantId?: string }): Promise<void>;
  setUserRoles(user: User, roles: string[], scope?: { tenantId?: string }): Promise<void>;
  removeUser(user: User): Promise<void>;
  revokePermissionFromRole(role: string, permission: string): Promise<void>;
  syncRolePermissions(role: string, permissions: string[]): Promise<void>;
  deleteRole(role: string): Promise<boolean>;
  getPermissionsForUser(user: User, scope?: { tenantId?: string }): Promise<string[]>;
  getRolesForUser(user: User, scope?: { tenantId?: string }): Promise<string[]>;
  giveUserPermission?(user: User, permission: string): Promise<void>;
  revokeUserPermission?(user: User, permission: string): Promise<void>;
}

export interface AdapterFixture<S extends ContractStore = ContractStore> {
  store: S;
  /** The adapter's `AuthzRbacModule.forRoot`, with the fixture's store and these options. */
  rbac(options: Record<string, unknown>): DynamicModule;
  /** Another store on the same connection. */
  sibling(): S;
  /** Delete every role assignment without the store: raw SQL, or another process. */
  revokeBehindTheStore(): Promise<unknown>;
  /** The adapter's `AuthzGrantsCache` class (its DI token). */
  cacheToken: Type<{ clear(): void; forget(user: User): void }>;
  close(): Promise<void>;
}

type Store = Record<string | symbol, unknown> & { tenantId?: string; role?: string; user?: User };

/** nestjs-context's semantics: one store per request, and `withTenant` runs in a COPY of it. */
const als = new AsyncLocalStorage<Store>();

export const context = {
  accessor: {
    traceId: () => undefined,
    userRef: () => als.getStore()?.user,
    tenantId: () => als.getStore()?.tenantId,
    get: () => als.getStore(),
    tenancy: () => ({ enabled: true }),
    tenantFilter: () => {
      const { tenantId: id, role } = als.getStore() ?? {};
      return id === undefined
        ? { mode: 'tenantless' }
        : { mode: 'tenant', tenant: { id, kind: 'org', source: 'app', ...(role ? { role } : {}) } };
    },
  },
  request: <T>(tenantId: string | undefined, fn: () => T, caller: Store = {}): T =>
    als.run(tenantId === undefined ? { ...caller } : { ...caller, tenantId }, fn),
  withTenant: <T>(tenantId: string, fn: () => T): T => als.run({ ...als.getStore(), tenantId }, fn),
  /** Rewrites the store in place, as `Context.setTenant` does. */
  setTenant: (tenantId: string): void => {
    Object.assign(als.getStore() ?? {}, { tenantId });
  },
};

/** Boot the official module, the core and the adapter's module. */
export async function bootAdapter(rbac: DynamicModule) {
  const moduleRef = await Test.createTestingModule({
    imports: [AuthorizationModule.forRoot(), AuthzModule.forRoot(), rbac],
    providers: [{ provide: CONTEXT_ACCESSOR, useValue: context.accessor }],
  }).compile();
  await moduleRef.init();
  const gate = moduleRef.get(Gate);
  // Without a gate a denied ability would be "unresolved" and throw.
  gate.define('posts.publish', () => false);
  return { moduleRef, gate };
}

export const alice: User = { type: 'user', id: 1 };

export function tenantSwitchContract(open: () => Promise<AdapterFixture>): void {
  let fx: AdapterFixture;
  let gate: Gate;
  let close: () => Promise<void>;

  beforeEach(async () => {
    fx = await open();
    await fx.store.givePermissionToRole('editor', 'posts.publish');
    await fx.store.assignRole(alice, 'editor', { tenantId: 'acme' });
  });
  afterEach(async () => {
    await close();
    await fx.close();
  });

  const boot = async (options: Record<string, unknown> = {}) => {
    const booted = await bootAdapter(fx.rbac(options));
    gate = booted.gate;
    close = () => booted.moduleRef.close();
  };

  it('Context.withTenant inside a request does not reuse the previous tenant’s grants', async () => {
    await boot();
    await context.request('acme', async () => {
      const user = gate.forUser(alice);
      expect(await user.allows('posts.publish')).toBe(true);
      expect(await user.hasRole('editor')).toBe(true);
      await context.withTenant('globex', async () => {
        expect(await user.allows('posts.publish')).toBe(false);
        expect(await user.hasRole('editor')).toBe(false);
      });
      expect(await user.allows('posts.publish')).toBe(true);
    });
  });

  it('nor does Context.setTenant, which rewrites the same store', async () => {
    await boot();
    await context.request('acme', async () => {
      const user = gate.forUser(alice);
      expect(await user.allows('posts.publish')).toBe(true);
      expect(await user.hasRole('editor')).toBe(true);
      context.setTenant('globex');
      expect(await user.allows('posts.publish')).toBe(false);
      expect(await user.hasRole('editor')).toBe(false);
    });
  });

  it('nor does runInTenantScope', async () => {
    await boot();
    await context.request('acme', async () => {
      const user = gate.forUser(alice);
      expect(await user.allows('posts.publish')).toBe(true);
      expect(await runInTenantScope('globex', () => user.allows('posts.publish'))).toBe(false);
      expect(await runInTenantScope(null, () => user.hasRole('editor'))).toBe(false);
    });
  });

  it('nor does an explicit `tenant` resolver that changes its answer', async () => {
    let tenant = 'acme';
    await boot({ tenant: () => tenant });
    await context.request(undefined, async () => {
      const user = gate.forUser(alice);
      expect(await user.allows('posts.publish')).toBe(true);
      expect(await user.hasRole('editor')).toBe(true);
      tenant = 'globex';
      expect(await user.allows('posts.publish')).toBe(false);
      expect(await user.hasRole('editor')).toBe(false);
    });
  });
}

/** The opt-in `cache` option. `Store` is the adapter's store class, whose reads are counted. */
export function grantsCacheContract(
  open: () => Promise<AdapterFixture>,
  Store: { prototype: ContractStore },
): void {
  const TTL = 5_000;
  let fx: AdapterFixture;
  let gate: Gate;
  let cache: { clear(): void; forget(user: User): void };
  let close: (() => Promise<void>) | undefined;
  let clock: number;
  let permissionReads: ReturnType<typeof vi.spyOn>;
  let roleReads: ReturnType<typeof vi.spyOn>;

  beforeEach(async () => {
    fx = await open();
    await fx.store.givePermissionToRole('editor', 'posts.publish');
    await fx.store.assignRole(alice, 'editor', { tenantId: 'acme' });
    clock = 1_000;
    vi.spyOn(performance, 'now').mockImplementation(() => clock);
    permissionReads = vi.spyOn(Store.prototype, 'getPermissionsForUser');
    roleReads = vi.spyOn(Store.prototype, 'getRolesForUser');
  });
  afterEach(async () => {
    vi.restoreAllMocks();
    await close?.();
    close = undefined;
    await fx.close();
  });

  const boot = async (options: Record<string, unknown> = { cache: { ttlMs: TTL } }) => {
    const booted = await bootAdapter(fx.rbac(options));
    gate = booted.gate;
    cache = booted.moduleRef.get(fx.cacheToken, { strict: false });
    close = () => booted.moduleRef.close();
  };
  /** One request in `tenantId`: may the user publish, and are they an editor? */
  const ask = (tenantId: string | undefined, user: User = alice, caller: Store = {}) =>
    context.request(
      tenantId,
      async () => ({
        can: await gate.forUser(user).allows('posts.publish'),
        editor: await gate.forUser(user).hasRole('editor'),
      }),
      caller,
    );
  const YES = { can: true, editor: true };
  const NO = { can: false, editor: false };

  it('is on by default, for 5 seconds', async () => {
    await boot({});
    expect(await ask('acme')).toEqual(YES);
    await fx.revokeBehindTheStore();
    clock += 4_999;
    expect(await ask('acme')).toEqual(YES);
    expect(permissionReads).toHaveBeenCalledTimes(1);
    clock += 1;
    expect(await ask('acme')).toEqual(NO);
  });

  it('cache: false reads the store in each request, and sees any change', async () => {
    await boot({ cache: false });
    expect(await ask('acme')).toEqual(YES);
    expect(await ask('acme')).toEqual(YES);
    expect(permissionReads).toHaveBeenCalledTimes(2);
    expect(roleReads).toHaveBeenCalledTimes(2);
    await fx.revokeBehindTheStore();
    expect(await ask('acme')).toEqual(NO);
  });

  it('answers later requests from one read', async () => {
    await boot();
    for (let i = 0; i < 5; i++) expect(await ask('acme')).toEqual(YES);
    expect(permissionReads).toHaveBeenCalledTimes(1);
    expect(roleReads).toHaveBeenCalledTimes(1);
  });

  it('never answers one tenant, the global scope or another user from someone else’s entry', async () => {
    await boot();
    expect(await ask('acme')).toEqual(YES);
    expect(await ask('globex')).toEqual(NO);
    expect(await ask(undefined)).toEqual(NO);
    expect(await ask('acme', { type: 'service', id: 1 })).toEqual(NO);
    expect(await ask('acme', { type: 'user', id: 2 })).toEqual(NO);
    const mixed = await Promise.all(['acme', 'globex', 'acme', 'globex'].map((t) => ask(t)));
    expect(mixed).toEqual([YES, NO, YES, NO]);
  });

  describe.each<
    [string, (store: ContractStore) => Promise<unknown>, { can: boolean; editor: boolean }]
  >([
    ['removeRole', (s) => s.removeRole(alice, 'editor', { tenantId: 'acme' }), NO],
    ['setUserRoles', (s) => s.setUserRoles(alice, [], { tenantId: 'acme' }), NO],
    ['removeUser', (s) => s.removeUser(alice), NO],
    ['deleteRole', (s) => s.deleteRole('editor'), NO],
    [
      'revokePermissionFromRole',
      (s) => s.revokePermissionFromRole('editor', 'posts.publish'),
      { can: false, editor: true },
    ],
    [
      'syncRolePermissions',
      (s) => s.syncRolePermissions('editor', []),
      { can: false, editor: true },
    ],
  ])('%s', (_name, revoke, after) => {
    it('revokes for the very next request', async () => {
      await boot();
      expect(await ask('acme')).toEqual(YES);
      await revoke(fx.store);
      expect(await ask('acme')).toEqual(after);
    });
    it('also through another store on the same connection', async () => {
      await boot();
      expect(await ask('acme')).toEqual(YES);
      await revoke(fx.sibling());
      expect(await ask('acme')).toEqual(after);
    });
  });

  it('a new grant applies to the very next request', async () => {
    await boot();
    expect(await ask('globex')).toEqual(NO);
    await fx.store.assignRole(alice, 'editor', { tenantId: 'globex' });
    expect(await ask('globex')).toEqual(YES);
    await fx.store.revokePermissionFromRole('editor', 'posts.publish');
    expect((await ask('globex')).can).toBe(false);
    await fx.store.givePermissionToRole('editor', 'posts.publish');
    expect((await ask('globex')).can).toBe(true);
  });

  it('direct user permissions are invalidated too', async () => {
    if (!fx.store.giveUserPermission || !fx.store.revokeUserPermission) return;
    await boot();
    expect((await ask('globex')).can).toBe(false);
    await fx.store.giveUserPermission(alice, 'posts.publish');
    expect((await ask('globex')).can).toBe(true);
    await fx.store.revokeUserPermission(alice, 'posts.publish');
    expect((await ask('globex')).can).toBe(false);
  });

  it('a revocation the store cannot see is dead ttlMs after the read, however often it is used', async () => {
    await boot();
    expect(await ask('acme')).toEqual(YES);
    await fx.revokeBehindTheStore();
    for (const elapsed of [1_000, 3_000, TTL - 1]) {
      clock = 1_000 + elapsed;
      // Within the documented bound, and a hit does not extend it.
      expect(await ask('acme')).toEqual(YES);
    }
    clock = 1_000 + TTL;
    expect(await ask('acme')).toEqual(NO);
  });

  it('clear() and forget() apply such a revocation at once', async () => {
    await boot();
    expect(await ask('acme')).toEqual(YES);
    await fx.revokeBehindTheStore();
    cache.forget({ type: 'user', id: 2 });
    expect(await ask('acme')).toEqual(YES);
    cache.forget(alice);
    expect(await ask('acme')).toEqual(NO);

    await fx.store.assignRole(alice, 'editor', { tenantId: 'acme' });
    expect(await ask('acme')).toEqual(YES);
    await fx.revokeBehindTheStore();
    cache.clear();
    expect(await ask('acme')).toEqual(NO);
  });

  it('a read in flight during a revocation is not reused after it', async () => {
    await boot();
    let release = () => {};
    const held = new Promise<void>((resolve) => {
      release = resolve;
    });
    const started = new Promise<void>((resolve) => {
      permissionReads.mockImplementationOnce(async () => {
        resolve();
        await held;
        return ['posts.publish'];
      });
    });
    const early = context.request('acme', () => gate.forUser(alice).allows('posts.publish'));
    await started;
    await fx.store.removeRole(alice, 'editor', { tenantId: 'acme' });
    release();
    expect(await early).toBe(true); // it asked before the revocation
    expect(await ask('acme')).toEqual(NO);
  });

  it('a failed read is not cached', async () => {
    await boot();
    permissionReads.mockRejectedValueOnce(new Error('db down'));
    await expect(ask('acme')).rejects.toThrow('db down');
    expect(await ask('acme')).toEqual(YES);
  });

  it('roles mapped by tenancy.roles follow the caller, and their permissions are invalidated', async () => {
    await boot({ cache: { ttlMs: TTL }, tenancy: { roles: { owner: 'editor' } } });
    const bob: User = { type: 'user', id: 2 };
    expect(await ask('globex', bob, { user: bob, role: 'owner' })).toEqual(YES);
    expect(await ask('globex', bob, { user: bob, role: 'member' })).toEqual(NO);
    await fx.store.revokePermissionFromRole('editor', 'posts.publish');
    expect((await ask('globex', bob, { user: bob, role: 'owner' })).can).toBe(false);
  });

  it('keeps at most maxEntries, dropping the least recently used', async () => {
    await boot({ cache: { ttlMs: TTL, maxEntries: 2 } });
    const can = (id: number) =>
      context.request('acme', () => gate.forUser({ type: 'user', id }).allows('posts.publish'));
    await can(1);
    await can(2);
    await can(1);
    await can(3); // drops 2
    await can(1);
    expect(permissionReads).toHaveBeenCalledTimes(3);
    await can(2);
    expect(permissionReads).toHaveBeenCalledTimes(4);
  });

  it.each([{ ttlMs: 0 }, { ttlMs: Number.POSITIVE_INFINITY }, { ttlMs: 1_000, maxEntries: 0 }])(
    'rejects %o',
    async (options) => {
      await expect(boot({ cache: options })).rejects.toThrow(/`cache\./);
    },
  );
}
