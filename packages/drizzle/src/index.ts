export type { UserRef, UserRefInput } from '@dudousxd/nestjs-authz/store-kit';
export type {
  AuthzRbacModuleAsyncOptions,
  AuthzRbacModuleBaseOptions,
  AuthzRbacModuleOptions,
  UserRefMapper,
} from './authz-rbac.module.js';
export {
  AUTHZ_RBAC_OPTIONS,
  AUTHZ_RBAC_STORE,
  AuthzRbacModule,
  defaultUserRefMapper,
} from './authz-rbac.module.js';
export type {
  RoleAssignment,
  RoleAssignmentFilter,
  UserAuthz,
  UserRoleAssignment,
} from './drizzle-authz.store.js';
export { DrizzleAuthzStore } from './drizzle-authz.store.js';
export { type AuthzCacheOptions, AuthzGrantsCache } from './grants-cache.js';
export type { AuthzTables } from './schema.js';
export {
  authzSchemaDdl,
  authzTables,
  createAuthzTables,
  DEFAULT_TABLE_NAMES,
  GLOBAL_TENANT,
} from './schema.js';
export type { ScopeColumns, ScopeResolver } from './scope.js';
export { applyScope, compileScope } from './scope.js';
export type { AuthzTenancyOption, TenantResolver } from './tenancy.js';
export type {
  AuthzStoreOptions,
  DrizzlePgDatabase,
  RoleAssignmentScope,
  TableNames,
  TenantScope,
} from './types.js';
