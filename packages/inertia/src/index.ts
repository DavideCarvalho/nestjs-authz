export const VERSION = '1.0.2';

export { authorizeResource, authorizeResourceForUser } from './authorize-resource.js';
export {
  AuthzDenialFilter,
  DEFAULT_FORBIDDEN_URL,
  DEFAULT_LOGIN_URL,
} from './authz-denial.filter.js';
export { AuthzInertiaInterceptor } from './authz-inertia.interceptor.js';
export { AuthzInertiaModule } from './module.js';
export type {
  AbilityNamer,
  CanMap,
  ResolveAbilitiesOptions,
} from './resolve-abilities.js';
export {
  defaultAbilityNamer,
  resolveClassAbilities,
} from './resolve-abilities.js';
export type { CreateAuthzShareOptions } from './share.js';
export { createAuthzShare, DEFAULT_PROP_KEY } from './share.js';
export { AUTHZ_INERTIA_OPTIONS } from './tokens.js';
export type {
  AuthzDenialOptions,
  AuthzInertiaOptions,
  InertiaShareable,
  RequestWithInertia,
  SharedAuthProps,
} from './types.js';
