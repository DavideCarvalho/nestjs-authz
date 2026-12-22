import {
  type AdapterFixture,
  grantsCacheContract,
  tenantSwitchContract,
} from '../../core/test/support/rbac-adapter-contract.js';
import { AuthzRbacModule } from '../src/authz-rbac.module.js';
import { AuthzGrantsCache } from '../src/grants-cache.js';
import { TypeOrmAuthzStore } from '../src/typeorm-authz.store.js';
import { describeIntegration, freshAuthzDataSource, targetDialect } from './support/datasource.js';

async function open(): Promise<AdapterFixture<TypeOrmAuthzStore>> {
  const fx = await freshAuthzDataSource();
  const store = new TypeOrmAuthzStore(fx.ds, fx.options);
  await store.ensureSchema();
  return {
    store,
    rbac: (options) => AuthzRbacModule.forRoot({ store, autoCreateSchema: false, ...options }),
    sibling: () => new TypeOrmAuthzStore(fx.ds, fx.options),
    revokeBehindTheStore: () => fx.ds.query(`DELETE FROM ${fx.names.userRole}`),
    cacheToken: AuthzGrantsCache,
    close: () => fx.ds.destroy(),
  };
}

describeIntegration(`tenant switch inside a request (TypeORM, ${targetDialect()})`, () => {
  tenantSwitchContract(open);
});

describeIntegration(`opt-in grants cache (TypeORM, ${targetDialect()})`, () => {
  grantsCacheContract(open, TypeOrmAuthzStore);
});
