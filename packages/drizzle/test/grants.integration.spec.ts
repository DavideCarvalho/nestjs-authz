import {
  type AdapterFixture,
  tenantSwitchContract,
} from '../../core/test/support/rbac-adapter-contract.js';
import { AuthzRbacModule } from '../src/authz-rbac.module.js';
import { DrizzleAuthzStore } from '../src/drizzle-authz.store.js';
import { describeIntegration, freshAuthzDb, targetDialect } from './support/db.js';

async function open(): Promise<AdapterFixture<DrizzleAuthzStore>> {
  const fx = await freshAuthzDb();
  const store = new DrizzleAuthzStore(fx.db, fx.options);
  await store.ensureSchema();
  return {
    store,
    rbac: (options) => AuthzRbacModule.forRoot({ store, ...options }),
    close: () => fx.close(),
  };
}

describeIntegration(`tenant switch inside a request (Drizzle, ${targetDialect()})`, () => {
  tenantSwitchContract(open);
});
