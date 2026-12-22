import { describe } from 'vitest';
import {
  type AdapterFixture,
  grantsCacheContract,
  tenantSwitchContract,
} from '../../core/test/support/rbac-adapter-contract.js';
import { AuthzRbacModule } from '../src/authz-rbac.module.js';
import { AuthzGrantsCache } from '../src/grants-cache.js';
import { PrismaAuthzStore } from '../src/prisma-authz.store.js';
import { makeFakeClient } from './fake-client.js';

async function open(): Promise<AdapterFixture<PrismaAuthzStore>> {
  const client = makeFakeClient({ rawQuery: true });
  return {
    store: new PrismaAuthzStore(client, { tenantScoped: true }),
    // The module builds its own stores from the client, the usual Prisma setup.
    rbac: (options) => AuthzRbacModule.forRoot({ client, tenantScoped: true, ...options }),
    sibling: () => new PrismaAuthzStore(client, { tenantScoped: true }),
    revokeBehindTheStore: () => client.userRole.deleteMany({ where: {} }),
    cacheToken: AuthzGrantsCache,
    close: async () => {},
  };
}

describe('tenant switch inside a request (Prisma, structural client)', () => {
  tenantSwitchContract(open);
});

describe('opt-in grants cache (Prisma, structural client)', () => {
  grantsCacheContract(open, PrismaAuthzStore);
});
