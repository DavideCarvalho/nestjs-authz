export type { UserRef, UserRefInput } from '@dudousxd/nestjs-authz/store-kit';
export type {
  AuthzRbacModuleAsyncOptions,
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
  AuthzEntitySchemaOptions,
  AuthzEntitySchemas,
  AuthzTableNames,
} from './entities.js';
export {
  AUTHZ_ENTITIES,
  AUTHZ_ENTITY_CLASSES,
  createAuthzEntitySchemas,
  DEFAULT_TABLE_NAMES,
  GLOBAL_TENANT,
  PermissionEntity,
  PermissionEntitySchema,
  RoleEntity,
  RoleEntitySchema,
  RolePermissionEntity,
  RolePermissionEntitySchema,
  UserRoleEntity,
  UserRoleEntitySchema,
} from './entities.js';
export { type AuthzCacheOptions, AuthzGrantsCache } from './grants-cache.js';
export type {
  RoleAssignment,
  RoleAssignmentFilter,
  RoleSourceOptions,
  TenantScope,
  UserAuthz,
  UserRoleAssignment,
} from './mikro-orm-authz.store.js';
export { MikroOrmAuthzStore } from './mikro-orm-authz.store.js';
// VALUE exports on purpose: these classes are the DI tokens `MikroOrmModule.forFeature()`
// registers, so `export type` would compile green and be `undefined` at runtime.
export {
  AuthzPermissionRepository,
  AuthzRolePermissionRepository,
  AuthzRoleRepository,
  AuthzUserRoleRepository,
} from './repositories.js';
export { authzSchemaSql, ensureAuthzSchema } from './schema.js';
export type { ScopeResolver } from './scope.js';
export { applyScope, compileScope } from './scope.js';
export type { AuthzTenancyOption, TenantResolver } from './tenancy.js';
export type { AuthzStoreOptions } from './types.js';
