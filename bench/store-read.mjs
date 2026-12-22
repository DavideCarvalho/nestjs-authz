// CPU of one `getPermissionsForUser` call, baseline and branch alternating in ONE process, so load
// on the machine hits both alike. Run `authz.mjs time <adapter>` first: it seeds the database.
//
//   PG_PORT=<port> BASELINE_ROOT=/path/to/built/baseline node bench/store-read.mjs <typeorm|drizzle>
import { createRequire } from 'node:module';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const adapter = process.argv[2];
const branch = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const connection = {
  host: '127.0.0.1',
  port: Number(process.env.PG_PORT),
  user: 'postgres',
  password: 'pg',
  database: `bench_${adapter}`,
};

async function open(root) {
  const require = createRequire(resolve(root, `packages/${adapter}/package.json`));
  const load = (name) => import(pathToFileURL(require.resolve(name)).href);
  await load('reflect-metadata');
  const lib = await import(pathToFileURL(resolve(root, `packages/${adapter}/dist/index.js`)).href);
  if (adapter === 'drizzle') {
    const pg = (await load('pg')).default;
    const { drizzle } = await load('drizzle-orm/node-postgres');
    return new lib.DrizzleAuthzStore(drizzle(new pg.Pool({ ...connection, max: 2 })));
  }
  const { DataSource } = await load('typeorm');
  return new lib.TypeOrmAuthzStore(
    await new DataSource({
      type: 'postgres',
      ...connection,
      username: connection.user,
      entities: [...lib.AUTHZ_ENTITIES],
    }).initialize(),
  );
}

const stores = [await open(process.env.BASELINE_ROOT), await open(branch)];
const cpu = [[], []];
const wall = [[], []];
for (let round = -5; round < 40; round++) {
  for (const which of round % 2 ? [1, 0] : [0, 1]) {
    const before = process.cpuUsage();
    const start = performance.now();
    for (let i = 0; i < 150; i++) {
      await stores[which].getPermissionsForUser({ type: 'user', id: i });
    }
    const used = process.cpuUsage(before);
    if (round < 0) continue;
    cpu[which].push((used.user + used.system) / 150);
    wall[which].push(((performance.now() - start) * 1000) / 150);
  }
}
const stat = (values) => {
  const v = [...values].sort((a, b) => a - b);
  return `${v[v.length >> 1].toFixed(0)} [${v[0].toFixed(0)}-${v.at(-1).toFixed(0)}]`;
};
for (const [i, name] of ['baseline', 'branch'].entries()) {
  console.log(adapter, name.padEnd(9), 'CPU us/call', stat(cpu[i]), ' wall us/call', stat(wall[i]));
}
process.exit(0);
