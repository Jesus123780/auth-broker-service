import { randomUUID } from 'node:crypto'

import { NextResponse } from 'next/server'

import { authConfig, isAuthBrokerDatabaseEnabled, isAuthBrokerEnabled } from '@/lib/config'
import { encrypt, hash, randomSecret } from '@/lib/crypto'
import { query, withClient } from '@/lib/db'
import { json, safeError } from '@/lib/http'
import { createStatelessState } from '@/lib/stateless'

export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

interface CreateTransactionInput {
  transactionId?: unknown
  installationId?: unknown
  installationSecret?: unknown
  storeId?: unknown
  invitationRef?: unknown
  sessionId?: unknown
  purpose?: unknown
  expectedEmail?: unknown
  browserState?: unknown
  pollSecret?: unknown
  returnOrigin?: unknown
  callbackUrl?: unknown
  callbackSecret?: unknown
  nonce?: unknown
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i
const SECRET = /^[A-Za-z0-9_-]{40,100}$/
const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,190}$/
const ID = /^[A-Za-z0-9_-]{1,80}$/

const remoteAddress = (request: Request): string =>
  (request.headers.get('x-forwarded-for') ?? 'unknown').split(',')[0]?.trim() || 'unknown'

const chargeRateLimit = async (installationId: string, ip: string): Promise<boolean> =>
  await withClient(async client => {
    await client.query('BEGIN')
    try {
      const now = new Date()
      const windowStart = new Date(Math.floor(now.getTime() / 60_000) * 60_000)
      for (const key of [hash(`installation:${installationId}`), hash(`ip:${ip}`)]) {
        const result = await client.query(
          `INSERT INTO auth_rate_buckets (bucket_key, window_start, requests)
           VALUES ($1, $2, 1)
           ON CONFLICT (bucket_key, window_start)
           DO UPDATE SET requests = auth_rate_buckets.requests + 1
           WHERE auth_rate_buckets.requests < 15
           RETURNING requests`,
          [key, windowStart]
        )
        if (result.rowCount !== 1) {
          await client.query('ROLLBACK')
          return false
        }
      }
      await client.query('COMMIT')
      return true
    } catch (error) {
      await client.query('ROLLBACK')
      throw error
    }
  })

export async function POST(request: Request): Promise<NextResponse> {
  if (!isAuthBrokerEnabled()) return safeError('AUTH_BROKER_DISABLED', 503)
  try {
    const origin = request.headers.get('origin')
    if (origin && origin !== authConfig().serviceUrl) return safeError('ORIGIN_NOT_ALLOWED', 403)

    const body = await request.json().catch(() => null) as CreateTransactionInput | null
    if (!body || typeof body !== 'object') return safeError('INVALID_REQUEST', 400)

    // Stateless mode: Vercel holds no transaction or account data. The
    // encrypted OAuth state carries only short-lived protocol material; the
    // POS backend owns and consumes its pending transaction locally.
    if (!isAuthBrokerDatabaseEnabled()) {
      const transactionId = typeof body.transactionId === 'string' ? body.transactionId : ''
      const installationId = typeof body.installationId === 'string' ? body.installationId : ''
      const returnOrigin = typeof body.returnOrigin === 'string' ? body.returnOrigin : ''
      const callbackUrl = typeof body.callbackUrl === 'string' ? body.callbackUrl : undefined
      const callbackSecret = typeof body.callbackSecret === 'string' ? body.callbackSecret : undefined
      const nonce = typeof body.nonce === 'string' ? body.nonce : ''
      const { state } = createStatelessState({
        transactionId, installationId, returnOrigin, callbackUrl, callbackSecret, nonce,
        ttlSeconds: authConfig().transactionTtlSeconds
      })
      const authorizationUrl = new URL(`/authorize/${transactionId}`, authConfig().serviceUrl)
      authorizationUrl.searchParams.set('state', state)
      return json({ transactionId, authorizationUrl: authorizationUrl.toString(), expiresAt: new Date(Date.now() + authConfig().transactionTtlSeconds * 1000).toISOString() }, 201)
    }

    const installationId = typeof body.installationId === 'string' ? body.installationId : ''
    const installationSecret = typeof body.installationSecret === 'string' ? body.installationSecret : ''
    const sessionId = typeof body.sessionId === 'string' ? body.sessionId : ''
    const pollSecret = typeof body.pollSecret === 'string' ? body.pollSecret : ''
    const browserState = typeof body.browserState === 'string' ? body.browserState : ''
    const purpose = body.purpose
    const storeId = body.storeId === null || body.storeId === undefined ? null : String(body.storeId)
    const invitationRef = body.invitationRef === null || body.invitationRef === undefined ? null : String(body.invitationRef)
    const expectedEmail = body.expectedEmail === null || body.expectedEmail === undefined
      ? null
      : String(body.expectedEmail).trim().toLowerCase()

    if (!UUID.test(installationId) || !SECRET.test(installationSecret) || !UUID.test(sessionId) || !SECRET.test(pollSecret) ||
        !SECRET.test(browserState) || (purpose !== 'LOGIN' && purpose !== 'INVITATION') ||
        (purpose === 'INVITATION' && (!storeId || !ID.test(storeId) || !invitationRef || !ID.test(invitationRef) || !expectedEmail || !EMAIL.test(expectedEmail))) ||
        (purpose === 'LOGIN' && (storeId !== null || invitationRef !== null || expectedEmail !== null))) {
      return safeError('INVALID_REQUEST', 400)
    }

    if (!(await chargeRateLimit(installationId, remoteAddress(request)))) return safeError('RATE_LIMITED', 429)

    const registered = await query<{ installation_id: string }>(
      `INSERT INTO auth_installations (installation_id, secret_hash)
       VALUES ($1, $2)
       ON CONFLICT (installation_id) DO UPDATE
         SET updated_at = NOW(), last_seen_at = NOW()
         WHERE auth_installations.secret_hash = EXCLUDED.secret_hash
       RETURNING installation_id`,
      [installationId, hash(installationSecret)]
    )
    if (registered.rowCount !== 1) return safeError('INSTALLATION_NOT_AUTHORIZED', 401)

    const id = randomUUID()
    const expiresAt = new Date(Date.now() + authConfig().transactionTtlSeconds * 1000)
    await withClient(async client => {
      await client.query(
        `INSERT INTO auth_transactions
          (id, installation_id, store_id, invitation_ref, session_id, purpose,
           expected_email_ciphertext, poll_secret_hash, browser_state_hash, status, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'CREATED', $10)`,
        [id, installationId, storeId, invitationRef, sessionId, purpose,
          expectedEmail ? encrypt(expectedEmail) : null, hash(pollSecret), hash(browserState), expiresAt]
      )
    })

    const authorizationUrl = new URL(`/authorize/${id}`, authConfig().serviceUrl).toString()
    return json({ transactionId: id, authorizationUrl, expiresAt: expiresAt.toISOString() }, 201)
  } catch {
    return safeError('SERVICE_UNAVAILABLE', 503)
  }
}
