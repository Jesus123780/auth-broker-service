import { createHash, randomBytes } from 'node:crypto'

import { OAuth2Client, type CodeChallengeMethod } from 'google-auth-library'
import { NextResponse, type NextRequest } from 'next/server'

import { authConfig, googleRedirectUri, isAuthBrokerDatabaseEnabled, isAuthBrokerEnabled } from '@/lib/config'
import { encrypt, hash } from '@/lib/crypto'
import { query } from '@/lib/db'
import { safeError } from '@/lib/http'
import { createPkcePair } from '@/lib/oidc'
import { readStatelessState } from '@/lib/stateless'

export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i
const COOKIE_PREFIX = '__Host-auth-broker-'

export async function GET(
  request: NextRequest,
  context: { params: Promise<{ transactionId: string }> }
): Promise<NextResponse> {
  if (!isAuthBrokerEnabled()) return safeError('AUTH_BROKER_DISABLED', 503)
  const { transactionId } = await context.params
  if (!UUID.test(transactionId)) return safeError('TRANSACTION_NOT_FOUND', 404)

  if (!isAuthBrokerDatabaseEnabled()) {
    const state = request.nextUrl.searchParams.get('state') ?? ''
    const data = readStatelessState(state)
    if (!data || data.transactionId !== transactionId) return safeError('TRANSACTION_EXPIRED_OR_INVALID', 410)
    const client = new OAuth2Client({
      clientId: authConfig().googleClientId,
      clientSecret: authConfig().googleClientSecret,
      redirectUri: googleRedirectUri()
    })
    const authorizationUrl = client.generateAuthUrl({
      response_type: 'code', response_mode: 'form_post',
      scope: ['openid', 'email', 'profile'], state,
      nonce: data.nonce,
      code_challenge: createPkcePairFromVerifier(data.verifier),
      code_challenge_method: 'S256' as CodeChallengeMethod,
      prompt: 'select_account'
    })
    const response = NextResponse.redirect(authorizationUrl, 302)
    response.headers.set('Cache-Control', 'no-store, private')
    response.headers.set('Referrer-Policy', 'no-referrer')
    response.headers.set('X-Content-Type-Options', 'nosniff')
    response.headers.set('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'")
    return response
  }

  const oauthState = randomBytes(32).toString('base64url')
  const nonce = randomBytes(32).toString('base64url')
  const { verifier, challenge } = createPkcePair()
  const browserBinding = randomBytes(32).toString('base64url')
  const transaction = await query<{
    id: string
  }>(
    `UPDATE auth_transactions
       SET status = 'AUTH_PENDING', oauth_state_hash = $2, nonce_ciphertext = $3,
           verifier_ciphertext = $4, browser_binding_hash = $5, updated_at = NOW()
     WHERE id = $1 AND status = 'CREATED' AND expires_at > NOW()
     RETURNING id`,
    [transactionId, hash(oauthState), encrypt(nonce), encrypt(verifier), hash(browserBinding)]
  ).catch(() => null)

  if (!transaction?.rowCount) return safeError('TRANSACTION_EXPIRED_OR_STARTED', 410)

  const client = new OAuth2Client({
    clientId: authConfig().googleClientId,
    clientSecret: authConfig().googleClientSecret,
    redirectUri: googleRedirectUri()
  })
  const authorizationUrl = client.generateAuthUrl({
    response_type: 'code',
    response_mode: 'form_post',
    scope: ['openid', 'email', 'profile'],
    state: oauthState,
    nonce,
    code_challenge: challenge,
    code_challenge_method: 'S256' as CodeChallengeMethod,
    prompt: 'select_account'
  })

  const response = NextResponse.redirect(authorizationUrl, 302)
  response.cookies.set(`${COOKIE_PREFIX}${transactionId}`, browserBinding, {
    httpOnly: true,
    secure: true,
    sameSite: 'none',
    path: '/',
    maxAge: authConfig().transactionTtlSeconds
  })
  response.headers.set('Cache-Control', 'no-store, private')
  response.headers.set('Referrer-Policy', 'no-referrer')
  response.headers.set('X-Content-Type-Options', 'nosniff')
  response.headers.set('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'")
  return response
}

const createPkcePairFromVerifier = (verifier: string): string =>
  createHash('sha256').update(verifier).digest('base64url')
