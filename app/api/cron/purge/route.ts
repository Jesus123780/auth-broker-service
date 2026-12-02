import { query } from '@/lib/db'
import { isAuthBrokerDatabaseEnabled, isAuthBrokerEnabled } from '@/lib/config'
import { json, safeError } from '@/lib/http'

export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

export async function GET(request: Request) {
  if (!isAuthBrokerEnabled()) return json({ status: 'disabled', purgedTransactions: 0, purgedRateBuckets: 0 })
  if (!isAuthBrokerDatabaseEnabled()) return json({ status: 'skipped', reason: 'database_disabled', purgedTransactions: 0, purgedRateBuckets: 0 })
  const secret = process.env.CRON_SECRET
  if (!secret || request.headers.get('authorization') !== `Bearer ${secret}`) return safeError('UNAUTHORIZED', 401)
  const [transactions, buckets] = await Promise.all([
    query(`DELETE FROM auth_transactions WHERE expires_at < NOW()`),
    query(`DELETE FROM auth_rate_buckets WHERE window_start < NOW() - INTERVAL '1 day'`)
  ])
  return json({ purgedTransactions: transactions.rowCount ?? 0, purgedRateBuckets: buckets.rowCount ?? 0 })
}
