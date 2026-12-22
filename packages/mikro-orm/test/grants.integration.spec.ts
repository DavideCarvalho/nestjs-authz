import { MikroORM } from '@mikro-orm/sqlite';
import { describe } from 'vitest';
import {
  type AdapterFixture,
  tenantSwitchContract,
} from '../../core/test/support/rbac-adapter-contract.js';
import { AuthzRbacModule } from '../src/authz-rbac.module.js';
import { createAuthzEntitySchemas } from '../src/entities.js';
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
    close: () => orm.close(true),
  };
}

describe('tenant switch inside a request (MikroORM, sqlite)', () => {
  tenantSwitchContract(open);
});
