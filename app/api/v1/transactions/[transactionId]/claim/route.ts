import { decrypt, hash } from '@/lib/crypto'
import { isAuthBrokerDatabaseEnabled, isAuthBrokerEnabled } from '@/lib/config'
import { query } from '@/lib/db'
import { bearer, json, safeError } from '@/lib/http'

export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

interface ClaimRow {
  status: string
  id_token_ciphertext: string | null
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i

export async function POST(
  request: Request,
  context: { params: Promise<{ transactionId: string }> }
) {
  if (!isAuthBrokerEnabled()) return safeError('AUTH_BROKER_DISABLED', 503)
  if (!isAuthBrokerDatabaseEnabled()) return safeError('AUTH_BROKER_DATABASE_DISABLED', 503)
  const { transactionId } = await context.params
  const pollSecret = bearer(request)
  if (!UUID.test(transactionId) || !pollSecret) return safeError('NOT_FOUND', 404)

  const result = await query<ClaimRow>(
    `WITH claimed AS (
       UPDATE auth_transactions
          SET status = 'CLAIMED', poll_secret_hash = '', updated_at = NOW()
        WHERE id = $1 AND poll_secret_hash = $2 AND status = 'AUTHENTICATED' AND expires_at > NOW()
        RETURNING id, id_token_ciphertext
     )
     UPDATE auth_transactions AS transaction
        SET id_token_ciphertext = NULL
       FROM claimed
      WHERE transaction.id = claimed.id
      RETURNING 'CLAIMED'::text AS status, claimed.id_token_ciphertext`,
    [transactionId, hash(pollSecret)]
  ).catch(() => null)

  if (result?.rowCount === 1) {
    const ciphertext = result.rows[0]?.id_token_ciphertext
    if (!ciphertext) return safeError('RESULT_UNAVAILABLE', 410)
    try {
      return json({ status: 'AUTHENTICATED', idToken: decrypt(ciphertext) })
    } catch {
      return safeError('RESULT_UNAVAILABLE', 410)
    }
  }

  const current = await query<{ status: string }>(
    `SELECT status FROM auth_transactions
      WHERE id = $1 AND poll_secret_hash = $2 AND expires_at > NOW()`,
    [transactionId, hash(pollSecret)]
  ).catch(() => null)
  const status = current?.rows[0]?.status
  if (!status) return safeError('NOT_FOUND_OR_EXPIRED', 404)
  if (status === 'CREATED' || status === 'AUTH_PENDING' || status === 'EXCHANGING') {
    return json({ status: 'PENDING' }, 202)
  }
  if (status === 'IDENTITY_MISMATCH') return json({ status, error: 'INVITED_IDENTITY_MISMATCH' }, 409)
  if (status === 'DENIED' || status === 'CANCELLED') return json({ status, error: 'AUTH_CANCELLED' }, 409)
  if (status === 'CLAIMED') return json({ status, error: 'RESULT_ALREADY_CLAIMED' }, 410)
  return json({ status: 'FAILED', error: 'AUTHENTICATION_FAILED' }, 409)
}
