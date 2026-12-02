import { query } from '@/lib/db'
import { isAuthBrokerDatabaseEnabled, isAuthBrokerEnabled } from '@/lib/config'
import { json, safeError } from '@/lib/http'

export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

export async function GET() {
  if (!isAuthBrokerEnabled()) return json({ status: 'disabled' })
  if (!isAuthBrokerDatabaseEnabled()) return json({ status: 'degraded', database: 'disabled' })
  try {
    await query('SELECT 1')
    return json({ status: 'ok' })
  } catch {
    return safeError('UNAVAILABLE', 503)
  }
}
