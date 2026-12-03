import { query } from '@/lib/db'
import { authConfig, brokerSigningPrivateKey, isAuthBrokerDatabaseEnabled, isAuthBrokerEnabled } from '@/lib/config'
import { json, safeError } from '@/lib/http'

export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

export async function GET() {
  if (!isAuthBrokerEnabled()) return json({ status: 'disabled' })
  if (!isAuthBrokerDatabaseEnabled()) {
    try {
      authConfig()
      brokerSigningPrivateKey()
      return json({ status: 'ok', mode: 'stateless', database: 'disabled' })
    } catch {
      return safeError('CONFIGURATION_REQUIRED', 503)
    }
  }
  try {
    await query('SELECT 1')
    return json({ status: 'ok' })
  } catch {
    return safeError('UNAVAILABLE', 503)
  }
}
