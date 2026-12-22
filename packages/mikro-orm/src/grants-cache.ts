// The cross-request cache of the RBAC module. The same file ships in every store adapter,
// like tenancy.ts, so an adapter never depends on a newer core.
import { normalizeUserRef, type UserRef } from '@dudousxd/nestjs-authz/store-kit';

/** The `ttlMs` used when the module gets no `cache` option. */
export const DEFAULT_CACHE_TTL_MS = 5_000;

/** The RBAC module's `cache` option. On by default; `cache: false` turns it off. */
export interface AuthzCacheOptions {
  /**
   * How long a user's roles and permissions may be reused, in milliseconds, counted from the
   * moment the read STARTED. It is also the longest a revoked grant can survive when the change
   * was not made through this process's store (another instance, raw SQL): keep it short.
   */
  ttlMs: number;
  /** Most entries kept (least recently used go first). Default `10_000`. */
  maxEntries?: number;
}

type Read = 'roles' | 'permissions';
type Listener = (user: UserRef | undefined) => void;

interface Entry {
  value: Promise<readonly string[]>;
  expiresAt: number;
}

/**
 * Who to tell when grants change, by the connection the stores share: two stores built from the
 * same connection invalidate each other's caches.
 */
const listeners = new WeakMap<object, Set<Listener>>();

/** Tell every cache reading `source` that `user`'s grants (or, without it, anyone's) changed. */
export function grantsChanged(source: object, user?: UserRef): void {
  for (const listener of listeners.get(source) ?? []) listener(user);
}

/**
 * Marks a store mutation: once it settles (even on a failure, which may have written part of it),
 * the caches over the store drop what it touched: its first argument's grants, or everyone's.
 */
export function changesGrants(of: 'user' | 'everyone') {
  return <A extends unknown[], R>(
    _target: object,
    _name: string,
    descriptor: TypedPropertyDescriptor<(...args: A) => Promise<R>>,
  ): void => {
    const mutate = descriptor.value;
    if (!mutate) return;
    descriptor.value = async function (this: { grantsSource(): object }, ...args: A): Promise<R> {
      try {
        return await mutate.apply(this, args);
      } finally {
        grantsChanged(this.grantsSource(), of === 'user' ? (args[0] as UserRef) : undefined);
      }
    };
  };
}

/** Prefix of every key of one user. `JSON.stringify` keeps `('a', 'b:c')` and `('a:b', 'c')` apart. */
function userPrefix(user: UserRef): string {
  const { type, id } = normalizeUserRef(user);
  return JSON.stringify([type, id]);
}

/**
 * Roles and permissions read from the store, reused across requests for `ttlMs`. Entries are keyed
 * by user, tenant and kind of read, so a tenant never sees another's. Only store reads are cached:
 * roles on the user object, `resolveRoles`, policies, `superAdmin` and the decision provider still
 * run on every check.
 *
 * Mutations through a store on the same connection drop the affected entries at once. After a write
 * this cannot see (raw SQL, another process, a transaction you commit later), call {@link clear} or
 * {@link forget}, or wait `ttlMs`. Inject it to do so; with `cache: false` it does nothing.
 */
export class AuthzGrantsCache {
  private readonly entries = new Map<string, Entry>();
  private readonly ttlMs: number;
  private readonly maxEntries: number;
  private readonly source: object;
  private readonly listener: Listener = (user) =>
    user === undefined ? this.clear() : this.forget(user);

  constructor(
    options: AuthzCacheOptions | false = { ttlMs: DEFAULT_CACHE_TTL_MS },
    source: object = {},
  ) {
    this.source = source;
    this.ttlMs = options ? options.ttlMs : 0;
    this.maxEntries = options ? (options.maxEntries ?? 10_000) : 0;
    if (!options) return;
    if (!Number.isFinite(this.ttlMs) || this.ttlMs <= 0) {
      throw new Error(
        `AuthzRbacModule: \`cache.ttlMs\` must be a positive number of milliseconds, got ${String(options.ttlMs)}.`,
      );
    }
    if (!Number.isInteger(this.maxEntries) || this.maxEntries < 1) {
      throw new Error(
        `AuthzRbacModule: \`cache.maxEntries\` must be a positive integer, got ${String(options.maxEntries)}.`,
      );
    }
    let set = listeners.get(source);
    if (!set) {
      set = new Set();
      listeners.set(source, set);
    }
    set.add(this.listener);
  }

  /** What `load` answers for `user` in `scope`, or a read of it younger than `ttlMs`. */
  read(
    kind: Read,
    user: UserRef,
    scope: { tenantId?: string },
    load: () => Promise<string[]>,
  ): Promise<readonly string[]> {
    if (this.ttlMs === 0) return load();
    const tenant = JSON.stringify(scope.tenantId ?? null);
    return this.remember(`${userPrefix(user)}${tenant}${kind}`, load);
  }

  /** The permissions of `roles`, whoever holds them (what `tenancy.roles` maps to). */
  ofRoles(roles: readonly string[], load: () => Promise<string[]>): Promise<readonly string[]> {
    if (this.ttlMs === 0) return load();
    return this.remember(`roles:${JSON.stringify([...roles].sort())}`, load);
  }

  private remember(key: string, load: () => Promise<string[]>): Promise<readonly string[]> {
    // Monotonic: a wall clock set back must not keep a revoked grant alive.
    const now = performance.now();
    const cached = this.entries.get(key);
    // Re-inserted either way, so the map stays ordered by last use.
    this.entries.delete(key);
    if (cached && cached.expiresAt > now) {
      this.entries.set(key, cached);
      return cached.value;
    }
    const entry: Entry = { value: load(), expiresAt: now + this.ttlMs };
    this.entries.set(key, entry);
    if (this.entries.size > this.maxEntries) {
      const oldest = this.entries.keys().next().value;
      if (oldest !== undefined) this.entries.delete(oldest);
    }
    // A failed read is never reused. An invalidated one is already out of the map.
    entry.value.catch(() => {
      if (this.entries.get(key) === entry) this.entries.delete(key);
    });
    return entry.value;
  }

  /**
   * Forget one user's roles and permissions, in every tenant: after changing what THAT user holds.
   * After changing what a role grants, call {@link clear}: it concerns every holder, and the
   * permissions of roles mapped by `tenancy.roles` are kept per role.
   */
  forget(user: UserRef): void {
    const prefix = userPrefix(user);
    for (const key of this.entries.keys()) if (key.startsWith(prefix)) this.entries.delete(key);
  }

  /** Forget everything. */
  clear(): void {
    this.entries.clear();
  }

  /** @internal Stop listening when the application closes. */
  onModuleDestroy(): void {
    listeners.get(this.source)?.delete(this.listener);
    this.clear();
  }
}
