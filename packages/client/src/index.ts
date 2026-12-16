export const VERSION = '1.0.0';

export type {
  AbilityStoreOptions,
  BatchAbilityRequest,
  BatchAbilityResult,
  CanBatchResolver,
  CanMap,
  CanResolver,
  FallbackMode,
  HydratableProps,
  ResourceRef,
} from './store.js';
export {
  AbilityStore,
  createCan,
  createCanBatch,
  hydrateFromInertiaProps,
  hydrateResource,
} from './store.js';
