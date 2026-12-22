import 'reflect-metadata';
import { AsyncLocalStorage } from 'node:async_hooks';
import { AuthzModule, CONTEXT_ACCESSOR, Gate, runInTenantScope } from '@dudousxd/nestjs-authz';
import { AuthorizationModule } from '@nestjs/authorization';
import type { DynamicModule } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { afterEach, beforeEach, expect, it } from 'vitest';

/**
 * Behaviour every store adapter shares, run by each adapter's own spec against its real store:
 * a tenant switch inside one request never reuses the previous tenant's grants.
 */

export type User = { type: string; id: string | number };

/** The slice of the four stores this contract drives. */
export interface ContractStore {
  givePermissionToRole(role: string, permission: string): Promise<void>;
  assignRole(user: User, role: string, scope?: { tenantId?: string }): Promise<void>;
}

export interface AdapterFixture<S extends ContractStore = ContractStore> {
  store: S;
  /** The adapter's `AuthzRbacModule.forRoot`, with the fixture's store and these options. */
  rbac(options: Record<string, unknown>): DynamicModule;
  close(): Promise<void>;
}

type Store = Record<string | symbol, unknown> & { tenantId?: string };

/** nestjs-context's semantics: one store per request, and `withTenant` runs in a COPY of it. */
const als = new AsyncLocalStorage<Store>();

export const context = {
  accessor: {
    traceId: () => undefined,
    userRef: () => undefined,
    tenantId: () => als.getStore()?.tenantId,
    get: () => als.getStore(),
    tenancy: () => ({ enabled: true }),
    tenantFilter: () => {
      const id = als.getStore()?.tenantId;
      return id === undefined
        ? { mode: 'tenantless' }
        : { mode: 'tenant', tenant: { id, kind: 'org', source: 'app' } };
    },
  },
  request: <T>(tenantId: string | undefined, fn: () => T): T =>
    als.run(tenantId === undefined ? {} : { tenantId }, fn),
  withTenant: <T>(tenantId: string, fn: () => T): T => als.run({ ...als.getStore(), tenantId }, fn),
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
