import {
  type AdapterFixture,
  tenantSwitchContract,
} from '../../core/test/support/rbac-adapter-contract.js';
import { AuthzRbacModule } from '../src/authz-rbac.module.js';
import { TypeOrmAuthzStore } from '../src/typeorm-authz.store.js';
import { describeIntegration, freshAuthzDataSource, targetDialect } from './support/datasource.js';

async function open(): Promise<AdapterFixture<TypeOrmAuthzStore>> {
  const fx = await freshAuthzDataSource();
  const store = new TypeOrmAuthzStore(fx.ds, fx.options);
  await store.ensureSchema();
  return {
    store,
    rbac: (options) => AuthzRbacModule.forRoot({ store, autoCreateSchema: false, ...options }),
    close: () => fx.ds.destroy(),
  };
}

describeIntegration(`tenant switch inside a request (TypeORM, ${targetDialect()})`, () => {
  tenantSwitchContract(open);
});
