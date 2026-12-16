// `@dudousxd/nestjs-authz/cerbos` — a DecisionProvider backed by a Cerbos PDP. Structural client
// types only: bring your own `@cerbos/http` / `@cerbos/grpc` client (no runtime dependency here).
export {
  type CerbosClientLike,
  CerbosDecisionProvider,
  type CerbosDecisionProviderOptions,
  type CerbosPrincipal,
  type CerbosResource,
  type CerbosResourceQuery,
  type CerbosValue,
} from './cerbos-decision.provider.js';
export {
  type CerbosFieldMapper,
  type CerbosPlanLike,
  type CerbosPlanOperand,
  CerbosPlanUnsupportedError,
  cerbosPlanToScope,
} from './plan.js';
