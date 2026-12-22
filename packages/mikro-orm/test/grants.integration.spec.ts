import { MikroORM } from '@mikro-orm/sqlite';
import { describe } from 'vitest';
import {
  type AdapterFixture,
  grantsCacheContract,
  tenantSwitchContract,
} from '../../core/test/support/rbac-adapter-contract.js';
import { AuthzRbacModule } from '../src/authz-rbac.module.js';
import { createAuthzEntitySchemas } from '../src/entities.js';
import { AuthzGrantsCache } from '../src/grants-cache.js';
import { MikroOrmAuthzStore } from '../src/mikro-orm-authz.store.js';

async function open(): Promise<AdapterFixture<MikroOrmAuthzStore>> {
  const orm = await MikroORM.init({
    dbName: ':memory:',
    entities: [...createAuthzEntitySchemas({}, { tenantScoped: true }).all],
    allowGlobalContext: true,
  });
  const store = new MikroOrmAuthzStore(orm.em);
  await store.ensureSchema();
  return {
    store,
    rbac: (options) => AuthzRbacModule.forRoot({ store, autoCreateSchema: false, ...options }),
    sibling: () => new MikroOrmAuthzStore(orm.em.fork()),
    revokeBehindTheStore: () => orm.em.getConnection().execute('delete from authz_user_role'),
    cacheToken: AuthzGrantsCache,
    close: () => orm.close(true),
  };
}

describe('tenant switch inside a request (MikroORM, sqlite)', () => {
  tenantSwitchContract(open);
});

describe('opt-in grants cache (MikroORM, sqlite)', () => {
  grantsCacheContract(open, MikroOrmAuthzStore);
});
