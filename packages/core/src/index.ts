// Rewritten from this package's package.json by `scripts/sync-version.mjs`, which the root
// `version-packages` script runs right after `changeset version`. The build is plain `tsc`
// and injects nothing, so the literal below is what ships in dist.
export const VERSION = '0.13.2';

// Extras on top of @nestjs/authorization. Its own API (@Policy, @Can, Can.Anyone,
// AuthorizationModule, AuthorizationService, AuthorizationGuard) is imported from there.

// Migration mode: `AuthzModule.forRoot({ unannotated: 'allow' })`
export { AuthzGuard } from './authz.guard.js';
export type {
  CanBatchRequestBody,
  CanBatchResultItem,
  CanRequestBody,
  CanResponseBody,
} from './can-endpoint.controller.js';
// Client endpoint
export { createCanController, DEFAULT_CAN_ENDPOINT_PATH } from './can-endpoint.controller.js';
export type {
  ConsoleAuthorize,
  ConsoleAuthorizeResult,
  ConsoleAuthorizer,
  ConsoleAuthorizerClass,
  ConsoleLoginOptions,
  ConsolePolicyCheck,
} from './console.js';
// Aviary console access (`authorize` on the durable/telescope/media/agent consoles)
export {
  AuthzConsoleGate,
  authorizeByPermission,
  authorizeByRoles,
  authorizeByToken,
  CONSOLE_GATE,
} from './console.js';
export type { ContextAccessor, ContextStore, UserRef } from './context-accessor.js';
export type {
  DecisionProvider,
  DecisionRequest,
  DecisionVerdict,
} from './decision-provider.js';
// External decision point (Cerbos adapter: `@dudousxd/nestjs-authz/cerbos`)
export { normalizeVerdict } from './decision-provider.js';
export { AuthzDecisionPublisher } from './decisions.js';
export { Permission, Roles } from './decorator/roles.decorator.js';
export type {
  AuthzDevTool,
  AuthzDevToolsDeps,
  AuthzDevToolsOptions,
  AuthzDevToolsRef,
  DevToolCall,
  DevToolInputProperty,
  DevToolInputSchema,
  DevToolsRegistration,
} from './dev-tools.js';
// Dev MCP tools (`@dudousxd/nestjs-agent-mcp-server`'s dev endpoint)
export {
  AuthzDevTools,
  authzDevTools,
  DEV_TOOLS_SLOT,
  registerAuthzDevTools,
} from './dev-tools.js';
export type {
  AuthzDecisionDiagnostic,
  AuthzDecisionReason,
  AuthzDecisionSource,
} from './diagnostics.js';
// Decisions
export { authzDecisionChannel, publishAuthzDecision } from './diagnostics.js';
export {
  AbilityNotResolvedException,
  AmbiguousAbilityException,
  AuthzException,
} from './errors/exceptions.js';
export type {
  AbilityArgsOf,
  BatchAbility,
  BatchItem,
  BatchPolicyCheck,
  BatchResult,
  GateExplanation,
} from './gate.js';
export { BoundGate, Gate } from './gate.js';
export type { ByIdOptions, CanArgsResolver } from './helpers.js';
// Helpers for the official @Can()
export {
  ability,
  authorizedResource,
  byId,
  getStaticCanArgs,
  permission,
  permissions,
  roles,
  STATIC_CAN_ARGS,
  staticCanArgs,
} from './helpers.js';
// Resource ↔ policy link
export { getPolicyResource, PolicyFor, policyForResource, policyLinks } from './links.js';
export { AuthzModule } from './module.js';
export type { OfficialCanRequirement } from './official.js';
// Reading the official metadata
export {
  isOfficialPolicy,
  OFFICIAL_CAN_ANYONE_METADATA,
  OFFICIAL_CAN_METADATA,
  OFFICIAL_POLICY_METADATA,
  OFFICIAL_PUBLIC_METADATA,
  readCanRequirements,
  routeRequirements,
} from './official.js';
export { PermissionCache } from './permission-cache.js';
export {
  CompiledPermissions,
  permissionMatches,
  permissionSatisfied,
} from './permission-matcher.js';
export type { PermissionProvider } from './permission-provider.js';
// Official policies and the super-admin base class
export {
  AuthzPolicy,
  decisionProviderBefore,
  GatePolicy,
  PermissionPolicy,
  RolePolicy,
  superAdminBefore,
} from './policies/index.js';
export type { IndexedPolicy } from './policy-index.js';
export { PolicyIndex } from './policy-index.js';
// RBAC seams
export { AuthzRbac } from './rbac.js';
export type { ResourceResolveHints, ResourceResolver } from './resource-resolver.js';
export { IdParamResourceResolver } from './resource-resolver.js';
export type { RbacDescription, RoleProvider, RoleResolver } from './role-provider.js';
export { defaultRoleResolver } from './role-provider.js';
export { currentUserOf } from './runtime.js';
export type {
  ScopeAll,
  ScopeCondition,
  ScopeConstraint,
  ScopeGroup,
  ScopeMethod,
  ScopeNode,
  ScopeNone,
  ScopeOperator,
  ScopeResult,
} from './scope.js';

// Query scoping
export {
  and,
  assertSafeIdentifier,
  eq,
  normalizeScope,
  or,
  SAFE_IDENTIFIER,
  scopeAll,
  scopeNone,
  where,
} from './scope.js';
export type { TenantScopeOverride } from './tenant-override.js';
export {
  currentTenantScopeOverride,
  runInTenantScope,
  runWithoutRequiredTenant,
  TENANT_SCOPE_SLOT,
} from './tenant-override.js';
export {
  AUTHZ_MODULE_OPTIONS,
  CONTEXT_ACCESSOR,
  DECISION_PROVIDER,
  PERMISSION_PROVIDER,
  POLICY_RESOURCE_METADATA,
  RESOURCE_HYDRATOR,
  RESOURCE_RESOLVER,
  ROLE_PROVIDER,
} from './tokens.js';
export type {
  AuthzModuleAsyncOptions,
  AuthzModuleOptions,
  AuthzModuleOptionsFactory,
  AuthzModuleStaticOptions,
  GateFn,
  PolicyResponse,
  PolicyResult,
  Resource,
  ResourceLoader,
  ResourceLoaderMap,
  SuperAdminHook,
  UnannotatedRoutes,
  User,
} from './types.js';
