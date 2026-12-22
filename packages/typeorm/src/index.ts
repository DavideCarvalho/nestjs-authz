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
export {
  AUTHZ_ENTITIES,
  type AuthzEntitiesOptions,
  authzEntities,
  DEFAULT_TABLE_NAMES,
  GLOBAL_TENANT,
  PermissionEntity,
  RoleEntity,
  RolePermissionEntity,
  UserPermissionEntity,
  UserRoleEntity,
} from './entities.js';
export { type AuthzCacheOptions, AuthzGrantsCache } from './grants-cache.js';
export { createAuthzTables, ensureAuthzSchema } from './schema.js';
export type { CompiledScope, ScopeResolver } from './scope.js';
export { applyScope, applyScopeConstraint, compileScope } from './scope.js';
export type { AuthzTenancyOption, TenantResolver } from './tenancy.js';
export type {
  RoleAssignment,
  RoleAssignmentFilter,
  UserAuthz,
  UserRoleAssignment,
} from './typeorm-authz.store.js';
export { TypeOrmAuthzStore } from './typeorm-authz.store.js';
export type { AuthzStoreOptions, RoleAssignmentScope, TableNames, TenantScope } from './types.js';
