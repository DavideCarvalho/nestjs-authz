// Before/after benchmark of the RBAC read path. Counts SQL statements, then times requests.
//
//   docker run -d --rm --name authz-bench-pg -e POSTGRES_PASSWORD=pg -p 127.0.0.1:0:5432 postgres:16-alpine
//   PG_PORT=<port> BASELINE_ROOT=/path/to/built/baseline node bench/authz.mjs count
//   PG_PORT=<port> BASELINE_ROOT=/path/to/built/baseline node bench/authz.mjs time typeorm
//
// Both checkouts must be built. Every measurement runs in its own process; baseline and branch
// alternate, so drift on the machine hits both.
import { execFile } from 'node:child_process';
import { createRequire } from 'node:module';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { promisify } from 'node:util';

const self = fileURLToPath(import.meta.url);
const ROUNDS = Number(process.env.ROUNDS ?? 7);
const MS = Number(process.env.MS ?? 800);
const CHECKS = 10;
const USERS = 500;

if (process.env.BENCH_CHILD) await child();
else await parent();

async function parent() {
  const branch = resolve(dirname(self), '..');
  const baseline = process.env.BASELINE_ROOT;
  if (!baseline) throw new Error('set BASELINE_ROOT to a built checkout of the base commit');
  const variants = [
    ['baseline', baseline, ''],
    ['branch', branch, ''],
    ['branch, no cache', branch, 'off'],
  ];
  const run = async (root, cache, mode, adapter) => {
    const { stdout } = await promisify(execFile)(process.execPath, [self], {
      env: { ...process.env, BENCH_CHILD: mode, BENCH_ROOT: root, CACHE: cache, ADAPTER: adapter },
    });
    return JSON.parse(stdout);
  };
  const [what, adapter] = process.argv.slice(2);
  if (what === 'count') {
    const adapters = ['typeorm', 'drizzle', 'mikro-orm', 'prisma'];
    const lines = await Promise.all(
      adapters.map(async (name) => {
        const out = [];
        for (const [variant, root, cache] of variants) {
          const counts = JSON.stringify(await run(root, cache, 'count', name));
          out.push(`${name.padEnd(10)} ${variant.padEnd(15)} ${counts}`);
        }
        return out;
      }),
    );
    console.log(`SQL statements\n${lines.flat().join('\n')}`);
    return;
  }
  if (what !== 'time' || !adapter) throw new Error('usage: authz.mjs count | time <adapter>');
  await run(baseline, '', 'seed', adapter);
  const samples = new Map(variants.map(([name]) => [name, []]));
  for (let round = 0; round < ROUNDS; round++) {
    const order = round % 2 ? [...variants].reverse() : variants;
    for (const [name, root, cache] of order) {
      samples.get(name).push(await run(root, cache, 'time', adapter));
    }
  }
  console.log(`${adapter}, Postgres: ${ROUNDS} rounds of ${MS} ms, median [min-max]`);
  for (const [name, list] of samples) {
    const stat = (key, digits) => {
      const v = list.map((s) => s[key]).sort((a, b) => a - b);
      const f = (n) => n.toFixed(digits);
      return `${f(v[v.length >> 1])} [${f(v[0])}-${f(v.at(-1))}]`;
    };
    console.log(name.padEnd(15), 'requests/s', stat('rps', 0), ' CPU us/request', stat('cpu', 1));
  }
}

async function child() {
  const root = process.env.BENCH_ROOT;
  const mode = process.env.BENCH_CHILD;
  const adapter = process.env.ADAPTER;
  const require = createRequire(resolve(root, `packages/${adapter}/package.json`));
  const load = (name) => import(pathToFileURL(require.resolve(name)).href);
  await load('reflect-metadata');
  const [{ Test }, { AuthorizationModule }, core, lib] = await Promise.all([
    load('@nestjs/testing'),
    load('@nestjs/authorization'),
    load('@dudousxd/nestjs-authz'),
    import(pathToFileURL(resolve(root, `packages/${adapter}/dist/index.js`)).href),
  ]);

  let statements = 0;
  const db = await openDb({
    adapter,
    load,
    lib,
    fresh: mode !== 'time',
    onStatement: () => statements++,
  });
  const { store } = db;
  if (mode !== 'time') await seed(store, mode === 'seed' ? USERS : 3);
  if (mode === 'seed') {
    console.log('{}');
    process.exit(0);
  }

  let current;
  const { AsyncLocalStorage } = await import('node:async_hooks');
  const als = new AsyncLocalStorage();
  const accessor = {
    traceId: () => undefined,
    tenantId: () => undefined,
    userRef: () => undefined,
    get: () => als.getStore(),
  };
  const moduleRef = await Test.createTestingModule({
    imports: [
      AuthorizationModule.forRoot(),
      core.AuthzModule.forRoot(),
      lib.AuthzRbacModule.forRoot({
        store,
        autoCreateSchema: false,
        ...(process.env.CACHE === 'off' ? { cache: false } : {}),
      }),
    ],
    providers: [{ provide: core.CONTEXT_ACCESSOR, useValue: accessor }],
  }).compile();
  await moduleRef.init();
  const gate = moduleRef.get(core.Gate);
  // A request: 10 permission checks and a role check for one user.
  const checks = async (id) => {
    const user = gate.forUser({ type: 'user', id });
    for (let i = 0; i < CHECKS; i++) await user.allows(`p${i}.read`);
    await user.hasRole('a');
  };
  const request = (id) => als.run({}, () => checks(id));

  if (mode === 'count') {
    const count = async (fn) => {
      statements = 0;
      await fn();
      return statements;
    };
    current = {
      firstRequest: await count(() => request(1)),
      next99Requests: await count(async () => {
        for (let i = 0; i < 99; i++) await request(1);
      }),
      elevenChecksWithoutRequestContext: await count(() => checks(2)),
    };
  } else {
    const loop = async (ms) => {
      const end = performance.now() + ms;
      let n = 0;
      await Promise.all(
        Array.from({ length: 8 }, async () => {
          while (performance.now() < end) await request(n++ % USERS);
        }),
      );
      return n;
    };
    await loop(300);
    const cpu = process.cpuUsage();
    const start = performance.now();
    const n = await loop(MS);
    const used = process.cpuUsage(cpu);
    current = {
      rps: (n * 1000) / (performance.now() - start),
      cpu: (used.user + used.system) / n,
    };
  }
  console.log(JSON.stringify(current));
  await moduleRef.close();
  await db.close();
  process.exit(0);
}

/** Two roles per user, 20 permissions per role. */
async function seed(store, users) {
  const roles = [
    ['a', 0],
    ['b', 20],
    ['c', 40],
  ];
  for (const [role, first] of roles) {
    const names = Array.from({ length: 20 }, (_, i) => `p${first + i}.read`);
    if (role === 'c') names.push('posts.*');
    await store.syncRolePermissions(role, names);
  }
  for (let id = 0; id < users; id += 25) {
    await Promise.all(
      Array.from({ length: Math.min(25, users - id) }, async (_, i) => {
        const user = { type: 'user', id: id + i };
        await store.assignRole(user, 'a');
        await store.assignRole(user, (id + i) % 2 ? 'b' : 'c');
      }),
    );
  }
}

async function openDb({ adapter, load, lib, fresh, onStatement }) {
  if (adapter === 'mikro-orm') {
    const { MikroORM } = await load('@mikro-orm/sqlite');
    const orm = await MikroORM.init({
      dbName: ':memory:',
      entities: [...lib.AUTHZ_ENTITIES],
      allowGlobalContext: true,
      debug: ['query'],
      logger: onStatement,
      colors: false,
    });
    const store = new lib.MikroOrmAuthzStore(orm.em);
    await store.ensureSchema();
    return { store, close: () => orm.close(true) };
  }
  const pgModule = await load('pg');
  const pg = pgModule.default ?? pgModule;
  const query = pg.Client.prototype.query;
  pg.Client.prototype.query = function (...args) {
    onStatement();
    return query.apply(this, args);
  };
  const connection = {
    host: '127.0.0.1',
    port: Number(process.env.PG_PORT),
    user: 'postgres',
    password: 'pg',
    database: `bench_${adapter}`,
  };
  if (fresh) {
    const admin = new pg.Client({ ...connection, database: 'postgres' });
    await admin.connect();
    await admin.query(`DROP DATABASE IF EXISTS "${connection.database}" WITH (FORCE)`);
    await admin.query(`CREATE DATABASE "${connection.database}"`);
    await admin.end();
  }
  const pool = new pg.Pool({ ...connection, max: 8 });
  if (adapter === 'typeorm') {
    const { DataSource } = await load('typeorm');
    const ds = await new DataSource({
      type: 'postgres',
      ...connection,
      username: connection.user,
      entities: [...lib.AUTHZ_ENTITIES],
    }).initialize();
    const store = new lib.TypeOrmAuthzStore(ds);
    if (fresh) await store.ensureSchema();
    return { store, close: () => ds.destroy() };
  }
  if (adapter === 'drizzle') {
    const { drizzle } = await load('drizzle-orm/node-postgres');
    const store = new lib.DrizzleAuthzStore(drizzle(pool));
    if (fresh) await store.ensureSchema();
    return { store, close: () => pool.end() };
  }
  // Prisma: the store's documented structural client, over pg. One statement per delegate call.
  for (const [table, columns] of Object.entries({
    authz_roles: '"id" text PRIMARY KEY, "name" text UNIQUE, "guard" text, "createdAt" timestamptz',
    authz_permissions:
      '"id" text PRIMARY KEY, "name" text UNIQUE, "guard" text, "createdAt" timestamptz',
    authz_role_permission:
      '"roleId" text, "permissionId" text, PRIMARY KEY ("roleId", "permissionId")',
    authz_user_role:
      '"userType" text, "userId" text, "roleId" text, PRIMARY KEY ("userType", "userId", "roleId")',
  })) {
    await pool.query(`CREATE TABLE "${table}" (${columns})`);
  }
  const delegate = (table) => {
    const where = (clause) => {
      const values = [];
      const parts = Object.entries(clause).map(([column, v]) => {
        values.push(v && typeof v === 'object' ? v.in : v);
        return v && typeof v === 'object'
          ? `"${column}" = ANY($${values.length})`
          : `"${column}" = $${values.length}`;
      });
      return [parts.length ? ` WHERE ${parts.join(' AND ')}` : '', values];
    };
    const find = async (clause, tail = '') => {
      const [text, values] = where(clause);
      return (await pool.query(`SELECT * FROM "${table}"${text}${tail}`, values)).rows;
    };
    return {
      create: async ({ data }) => {
        const keys = Object.keys(data);
        await pool.query(
          `INSERT INTO "${table}" (${keys.map((k) => `"${k}"`)}) VALUES (${keys.map((_, i) => `$${i + 1}`)})`,
          Object.values(data),
        );
        return data;
      },
      findFirst: async (args) => (await find(args.where, ' LIMIT 1'))[0] ?? null,
      findMany: (args) => find(args.where),
      deleteMany: async () => ({ count: 0 }),
    };
  };
  const client = {
    role: delegate('authz_roles'),
    permission: delegate('authz_permissions'),
    rolePermission: delegate('authz_role_permission'),
    userRole: delegate('authz_user_role'),
    $queryRawUnsafe: async (text, ...values) => (await pool.query(text, values)).rows,
    $queryRaw: async (strings, ...values) =>
      (
        await pool.query(
          strings.reduce((sql, part, i) => `${sql}$${i}${part}`),
          values,
        )
      ).rows,
  };
  return { store: new lib.PrismaAuthzStore(client), close: () => pool.end() };
}
