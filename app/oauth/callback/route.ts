import { randomBytes } from 'node:crypto'

import { OAuth2Client } from 'google-auth-library'
import { NextResponse, type NextRequest } from 'next/server'

import { authConfig, googleRedirectUri, isAuthBrokerDatabaseEnabled, isAuthBrokerEnabled } from '@/lib/config'
import { decrypt, encrypt, hash, safeEqualHash } from '@/lib/crypto'
import { query } from '@/lib/db'
import { safeError } from '@/lib/http'
import { validateGoogleIdentity } from '@/lib/oidc'
import { readStatelessState, signIdentityAssertion, type StatelessAuthState } from '@/lib/stateless'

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
  if (!isAuthBrokerDatabaseEnabled()) return statelessCallback(request)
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

const htmlEscape = (value: string): string => value
  .replaceAll('&', '&amp;').replaceAll('"', '&quot;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')

const statelessCompletion = (
  state: StatelessAuthState,
  payload: { status: 'success' | 'cancelled' | 'failed', assertion?: string }
): NextResponse => {
  const nonce = randomBytes(18).toString('base64url')
  const destination = state.mode === 'electron' ? state.callbackUrl as string : state.returnOrigin
  const safePayload = JSON.stringify({
    type: 'auth-broker-result', transactionId: state.transactionId,
    status: payload.status, ...(payload.assertion ? { assertion: payload.assertion } : {})
  }).replaceAll('<', '\\u003c').replaceAll('>', '\\u003e').replaceAll('&', '\\u0026')
  const html = state.mode === 'web'
    ? `<!doctype html><html><head><meta charset="utf-8"><meta name="referrer" content="no-referrer"><title>Autenticación</title></head><body><p>${payload.status === 'success' ? 'Autenticación completada. Puedes cerrar esta ventana.' : 'No se pudo completar la autenticación. Regresa a la aplicación.'}</p><script nonce="${nonce}">const result=${safePayload};if(window.opener){window.opener.postMessage(result,${JSON.stringify(state.returnOrigin)});window.close()}</script></body></html>`
    : `<!doctype html><html><head><meta charset="utf-8"><meta name="referrer" content="no-referrer"><title>Autenticación</title></head><body><p>Regresa a la aplicación para completar el acceso.</p><form id="handoff" method="post" action="${htmlEscape(destination)}"><input type="hidden" name="transactionId" value="${htmlEscape(state.transactionId)}"><input type="hidden" name="status" value="${payload.status}"><input type="hidden" name="callbackSecret" value="${htmlEscape(state.callbackSecret ?? '')}">${payload.assertion ? `<input type="hidden" name="assertion" value="${htmlEscape(payload.assertion)}">` : ''}</form><script nonce="${nonce}">document.getElementById('handoff').submit()</script></body></html>`
  const response = new NextResponse(html, { status: 200, headers: { 'Content-Type': 'text/html; charset=utf-8' } })
  response.headers.set('Cache-Control', 'no-store, private')
  response.headers.set('Referrer-Policy', 'no-referrer')
  response.headers.set('X-Content-Type-Options', 'nosniff')
  response.headers.set('Content-Security-Policy', `default-src 'none'; script-src 'nonce-${nonce}'; form-action ${state.mode === 'electron' ? new URL(destination).origin : "'none'"}; base-uri 'none'; frame-ancestors 'none'`)
  return response
}

const statelessCallback = async (request: NextRequest): Promise<NextResponse> => {
  try {
    const form = await request.formData()
    const rawState = String(form.get('state') ?? '')
    const state = readStatelessState(rawState)
    if (!state) return safeError('INVALID_OR_EXPIRED_OAUTH_STATE', 400)
    const providerError = String(form.get('error') ?? '')
    const code = String(form.get('code') ?? '')
    return await completeStatelessCallback(state, code, providerError)
  } catch {
    return safeError('INVALID_OAUTH_RESPONSE', 400)
  }
}

const completeStatelessCallback = async (
  state: StatelessAuthState,
  code: string,
  providerError: string
): Promise<NextResponse> => {
  if (providerError === 'access_denied') return statelessCompletion(state, { status: 'cancelled' })
  if (providerError || !code || code.length > 4096) return statelessCompletion(state, { status: 'failed' })
  try {
    const client = new OAuth2Client({
      clientId: authConfig().googleClientId,
      clientSecret: authConfig().googleClientSecret,
      redirectUri: googleRedirectUri()
    })
    const { tokens } = await client.getToken({ code, codeVerifier: state.verifier })
    if (!tokens.id_token) throw new Error('ID token missing')
    const ticket = await client.verifyIdToken({ idToken: tokens.id_token, audience: authConfig().googleClientId })
    const identity = validateGoogleIdentity(ticket.getPayload() as Record<string, unknown> | undefined, {
      clientId: authConfig().googleClientId,
      nonce: state.nonce
    })
    const assertion = signIdentityAssertion(state, identity)
    return statelessCompletion(state, { status: 'success', assertion })
  } catch {
    return statelessCompletion(state, { status: 'failed' })
  }
}
