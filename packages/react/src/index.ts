export const VERSION = '0.2.0';

export type {
  AbilityStoreOptions,
  CanMap,
  CanResolver,
  FallbackMode,
  HydratableProps,
  ResourceRef,
} from '@dudousxd/nestjs-authz-client';
// Re-export the framework-neutral store for convenience.
export {
  AbilityStore,
  createCan,
  hydrateFromInertiaProps,
  hydrateResource,
} from '@dudousxd/nestjs-authz-client';
export type { CanProps } from './can.js';
// Component
export { Can } from './can.js';
export type { AuthzContextValue, AuthzProviderProps } from './provider.js';
// Provider / context
export { AuthzProvider, useAuthzContext } from './provider.js';
export type { UseCanResult } from './use-can.js';
// Hook
export { useCan } from './use-can.js';
