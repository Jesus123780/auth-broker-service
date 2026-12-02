import { OAuth2Client } from 'google-auth-library'
import { NextResponse, type NextRequest } from 'next/server'

import { authConfig, googleRedirectUri, isAuthBrokerDatabaseEnabled, isAuthBrokerEnabled } from '@/lib/config'
import { decrypt, encrypt, hash, safeEqualHash } from '@/lib/crypto'
import { query } from '@/lib/db'
import { safeError } from '@/lib/http'
import { validateGoogleIdentity } from '@/lib/oidc'

export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

interface AuthTransactionRow {
  id: string
  nonce_ciphertext: string
  verifier_ciphertext: string
  browser_binding_hash: string
  expected_email_ciphertext: string | null
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i
const completionPage = (result: 'success' | 'denied' | 'failed', transactionId?: string) => {
  const response = NextResponse.redirect(new URL(`/auth-complete?result=${result}`, authConfig().serviceUrl), 303)
  if (transactionId) response.cookies.set(`__Host-auth-broker-${transactionId}`, '', {
    httpOnly: true, secure: true, sameSite: 'none', path: '/', maxAge: 0
  })
  response.headers.set('Cache-Control', 'no-store, private')
  response.headers.set('Referrer-Policy', 'no-referrer')
  response.headers.set('X-Content-Type-Options', 'nosniff')
  return response
}

export async function POST(request: NextRequest): Promise<NextResponse> {
  if (!isAuthBrokerEnabled()) return safeError('AUTH_BROKER_DISABLED', 503)
  if (!isAuthBrokerDatabaseEnabled()) return safeError('AUTH_BROKER_DATABASE_DISABLED', 503)
  let id: string | undefined
  try {
    const form = await request.formData()
    const state = String(form.get('state') ?? '')
    const code = String(form.get('code') ?? '')
    const providerError = String(form.get('error') ?? '')
    if (!state || state.length > 200) return safeError('INVALID_OAUTH_RESPONSE', 400)

    const found = await query<AuthTransactionRow>(
      `SELECT id, nonce_ciphertext, verifier_ciphertext, browser_binding_hash, expected_email_ciphertext
         FROM auth_transactions
        WHERE oauth_state_hash = $1 AND status = 'AUTH_PENDING' AND expires_at > NOW()`,
      [hash(state)]
    )
    const transaction = found.rows[0]
    if (!transaction || !UUID.test(transaction.id)) return safeError('INVALID_OAUTH_RESPONSE', 400)
    id = transaction.id

    const binding = request.cookies.get(`__Host-auth-broker-${id}`)?.value ?? ''
    if (!binding || !safeEqualHash(transaction.browser_binding_hash, binding)) {
      return safeError('INVALID_OAUTH_RESPONSE', 400)
    }

    const claimed = await query<{ id: string }>(
      `UPDATE auth_transactions SET status = 'EXCHANGING', updated_at = NOW()
        WHERE id = $1 AND oauth_state_hash = $2 AND status = 'AUTH_PENDING' AND expires_at > NOW()
        RETURNING id`,
      [id, hash(state)]
    )
    if (claimed.rowCount !== 1) return safeError('INVALID_OAUTH_RESPONSE', 409)

    if (providerError === 'access_denied') {
      await query(`UPDATE auth_transactions SET status = 'DENIED', nonce_ciphertext = NULL, verifier_ciphertext = NULL, expected_email_ciphertext = NULL, oauth_state_hash = NULL, browser_binding_hash = NULL, updated_at = NOW() WHERE id = $1`, [id])
      return completionPage('denied', id)
    }
    if (providerError || !code || code.length > 4096) {
      await query(`UPDATE auth_transactions SET status = 'FAILED', nonce_ciphertext = NULL, verifier_ciphertext = NULL, expected_email_ciphertext = NULL, oauth_state_hash = NULL, browser_binding_hash = NULL, updated_at = NOW() WHERE id = $1`, [id])
      return completionPage('failed', id)
    }

    const verifier = decrypt(transaction.verifier_ciphertext)
    const expectedNonce = decrypt(transaction.nonce_ciphertext)
    const client = new OAuth2Client({
      clientId: authConfig().googleClientId,
      clientSecret: authConfig().googleClientSecret,
      redirectUri: googleRedirectUri()
    })
    const { tokens } = await client.getToken({ code, codeVerifier: verifier })
    if (!tokens.id_token) throw new Error('ID token missing')
    const ticket = await client.verifyIdToken({ idToken: tokens.id_token, audience: authConfig().googleClientId })
    const identity = ticket.getPayload()
    const verified = validateGoogleIdentity(identity as Record<string, unknown> | undefined, {
      clientId: authConfig().googleClientId,
      nonce: expectedNonce
    })
    const email = verified.email

    if (transaction.expected_email_ciphertext) {
      const expectedEmail = decrypt(transaction.expected_email_ciphertext).trim().toLowerCase()
      if (expectedEmail !== email) {
        await query(
          `UPDATE auth_transactions SET status = 'IDENTITY_MISMATCH', nonce_ciphertext = NULL,
             verifier_ciphertext = NULL, expected_email_ciphertext = NULL, oauth_state_hash = NULL,
             browser_binding_hash = NULL, updated_at = NOW()
            WHERE id = $1 AND status = 'EXCHANGING'`,
          [id]
        )
        return completionPage('failed', id)
      }
    }

    await query(
      `UPDATE auth_transactions SET status = 'AUTHENTICATED', id_token_ciphertext = $2,
         nonce_ciphertext = NULL, verifier_ciphertext = NULL, expected_email_ciphertext = NULL,
         oauth_state_hash = NULL, browser_binding_hash = NULL, updated_at = NOW()
        WHERE id = $1 AND status = 'EXCHANGING' AND expires_at > NOW()`,
      [id, encrypt(tokens.id_token)]
    )
    return completionPage('success', id)
  } catch {
    if (id) {
      await query(
        `UPDATE auth_transactions SET status = 'FAILED', id_token_ciphertext = NULL,
           nonce_ciphertext = NULL, verifier_ciphertext = NULL, expected_email_ciphertext = NULL,
           oauth_state_hash = NULL, browser_binding_hash = NULL, updated_at = NOW()
          WHERE id = $1 AND status = 'EXCHANGING'`,
        [id]
      ).catch(() => undefined)
      return completionPage('failed', id)
    }
    return safeError('INVALID_OAUTH_RESPONSE', 400)
  }
}
