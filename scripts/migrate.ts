import { readFile } from 'node:fs/promises'
import { resolve } from 'node:path'

import { Pool } from 'pg'

const databaseUrl = process.env.DATABASE_URL
if (!databaseUrl) throw new Error('DATABASE_URL is required')

const url = new URL(databaseUrl)
const pool = new Pool({
  connectionString: url.toString(),
  ssl: url.hostname === 'localhost' || url.hostname === '127.0.0.1' ? false : { rejectUnauthorized: true },
  max: 1
})

try {
  const sql = await readFile(resolve(process.cwd(), 'migrations/001_auth_transactions.sql'), 'utf8')
  await pool.query(sql)
  process.stdout.write('Applied migration 001_auth_transactions.sql\n')
} finally {
  await pool.end()
}
