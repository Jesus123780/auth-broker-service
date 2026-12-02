import { hash } from '@/lib/crypto'
import { isAuthBrokerDatabaseEnabled, isAuthBrokerEnabled } from '@/lib/config'
import { query } from '@/lib/db'
import { bearer, json, safeError } from '@/lib/http'

export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i

export async function POST(request: Request, context: { params: Promise<{ transactionId: string }> }) {
  if (!isAuthBrokerEnabled()) return safeError('AUTH_BROKER_DISABLED', 503)
  if (!isAuthBrokerDatabaseEnabled()) return safeError('AUTH_BROKER_DATABASE_DISABLED', 503)
  const { transactionId } = await context.params
  const pollSecret = bearer(request)
  if (!UUID.test(transactionId) || !pollSecret) return safeError('NOT_FOUND', 404)
  const result = await query(
    `UPDATE auth_transactions SET status = 'CANCELLED', id_token_ciphertext = NULL,
       nonce_ciphertext = NULL, verifier_ciphertext = NULL, expected_email_ciphertext = NULL,
       oauth_state_hash = NULL, browser_binding_hash = NULL, poll_secret_hash = '', updated_at = NOW()
      WHERE id = $1 AND poll_secret_hash = $2 AND status IN ('CREATED', 'AUTH_PENDING', 'EXCHANGING')`,
    [transactionId, hash(pollSecret)]
  ).catch(() => null)
  if (result?.rowCount !== 1) return safeError('NOT_FOUND_OR_FINISHED', 404)
  return json({ status: 'CANCELLED' })
}
