import { drizzle } from 'drizzle-orm/node-postgres';
import { Pool } from 'pg';
import * as schema from './schema.ts';

// Global connection pool caching to persist across hot-reloads
declare global {
  var _postgresPool: Pool | undefined;
}

const TRANSIENT_IDLE_ERROR_CODES = new Set([
  'ECONNRESET',
  'EPIPE',
  'ETIMEDOUT',
  '57P01',
  '57P02',
  '57P03',
  '08000',
  '08003',
  '08006',
]);

function isTransientIdleDisconnect(err: any): boolean {
  if (!err) return false;
  const code = String(err.code || '');
  if (TRANSIENT_IDLE_ERROR_CODES.has(code)) return true;
  const msg = String(err.message || '');
  return /Connection terminated unexpectedly|terminating connection due to administrator command|server closed the connection unexpectedly|Client has encountered a connection error/i.test(msg);
}

export const createPool = () => {
  if (!global._postgresPool) {
    const sharedPoolOptions = {
      max: 15,
      idleTimeoutMillis: 10000,
      connectionTimeoutMillis: 15000,
      keepAlive: true,
      keepAliveInitialDelayMillis: 10000,
      allowExitOnIdle: true,
    };

    const poolConfig = process.env.DATABASE_URL
      ? {
          connectionString: process.env.DATABASE_URL,
          ...sharedPoolOptions,
        }
      : {
          host: process.env.SQL_HOST,
          user: process.env.SQL_USER,
          password: process.env.SQL_PASSWORD,
          database: process.env.SQL_DB_NAME,
          ...sharedPoolOptions,
        };

    global._postgresPool = new Pool(poolConfig);

    global._postgresPool.on('error', (err) => {
      // Scale-to-zero / idle DB sockets naturally close; pg.Pool automatically evicts them and opens a fresh client on next query.
      if (isTransientIdleDisconnect(err)) return;
      console.warn('SQL pool idle client warning:', err?.message || String(err));
    });
  }
  return global._postgresPool;
};

const pool = createPool();

export const db = drizzle(pool, { schema });
