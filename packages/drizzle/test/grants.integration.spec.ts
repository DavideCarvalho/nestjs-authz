import {
  type AdapterFixture,
  grantsCacheContract,
  tenantSwitchContract,
} from '../../core/test/support/rbac-adapter-contract.js';
import { AuthzRbacModule } from '../src/authz-rbac.module.js';
import { DrizzleAuthzStore } from '../src/drizzle-authz.store.js';
import { AuthzGrantsCache } from '../src/grants-cache.js';
import { describeIntegration, freshAuthzDb, targetDialect } from './support/db.js';

async function open(): Promise<AdapterFixture<DrizzleAuthzStore>> {
  const fx = await freshAuthzDb();
  const store = new DrizzleAuthzStore(fx.db, fx.options);
  await store.ensureSchema();
  return {
    store,
    rbac: (options) => AuthzRbacModule.forRoot({ store, ...options }),
    sibling: () => new DrizzleAuthzStore(fx.db, fx.options),
    revokeBehindTheStore: () => fx.query(`DELETE FROM ${fx.names.userRole}`),
    cacheToken: AuthzGrantsCache,
    close: () => fx.close(),
  };
}

describeIntegration(`tenant switch inside a request (Drizzle, ${targetDialect()})`, () => {
  tenantSwitchContract(open);
});

describeIntegration(`opt-in grants cache (Drizzle, ${targetDialect()})`, () => {
  grantsCacheContract(open, DrizzleAuthzStore);
});
