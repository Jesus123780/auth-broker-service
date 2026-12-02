import { Pool, type PoolClient, type QueryResultRow } from 'pg'

import { authConfig, isAuthBrokerDatabaseEnabled } from './config'

declare global {
  // Reuse the connection pool across warm Vercel invocations.
  // eslint-disable-next-line no-var
  var authBrokerPool: Pool | undefined
}

export const pool = (): Pool => {
  if (!isAuthBrokerDatabaseEnabled()) throw new Error('Authentication broker database is disabled')
  if (!globalThis.authBrokerPool) {
    const databaseUrl = new URL(authConfig().databaseUrl)
    const ssl = databaseUrl.hostname === 'localhost' || databaseUrl.hostname === '127.0.0.1'
      ? false
      : { rejectUnauthorized: true }
    globalThis.authBrokerPool = new Pool({
      connectionString: databaseUrl.toString(),
      max: 3,
      idleTimeoutMillis: 10_000,
      connectionTimeoutMillis: 5_000,
      ssl
    })
  }
  return globalThis.authBrokerPool
}

export const query = async <T extends QueryResultRow>(sql: string, values: unknown[] = []) =>
  await pool().query<T>(sql, values)

export const withClient = async <T>(work: (client: PoolClient) => Promise<T>): Promise<T> => {
  const client = await pool().connect()
  try {
    return await work(client)
  } finally {
    client.release()
  }
}
