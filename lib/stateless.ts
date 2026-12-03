import { createSign, randomUUID } from 'node:crypto'

import { authConfig, brokerSigningPrivateKey } from './config'
import { decrypt, encrypt } from './crypto'
import { isAllowedReturnOrigin } from './config'
import { createPkcePair } from './oidc'

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i
const SECRET = /^[A-Za-z0-9_-]{40,100}$/

export interface StatelessAuthState {
  transactionId: string
  installationId: string
  returnOrigin: string
  mode: 'web' | 'electron'
  callbackUrl?: string
  callbackSecret?: string
  nonce: string
  verifier: string
  expiresAt: number
}

export const createStatelessState = (input: {
  transactionId: string
  installationId: string
  returnOrigin: string
  callbackUrl?: string
  callbackSecret?: string
  nonce: string
  ttlSeconds: number
}): { state: string, nonce: string, challenge: string } => {
  if (!UUID.test(input.transactionId) || !UUID.test(input.installationId) || !isAllowedReturnOrigin(input.returnOrigin)) {
    throw new Error('Invalid local authentication context')
  }
  const electron = input.callbackUrl !== undefined || input.callbackSecret !== undefined
  if (electron) {
    if (!input.callbackUrl || !input.callbackSecret || !SECRET.test(input.callbackSecret)) throw new Error('Invalid desktop callback')
    const callback = new URL(input.callbackUrl)
    if (callback.protocol !== 'http:' || callback.hostname !== '127.0.0.1' || callback.pathname !== '/auth-broker-callback' || callback.search || callback.hash || callback.username || callback.password || !callback.port) {
      throw new Error('Invalid desktop callback')
    }
  }
  if (!SECRET.test(input.nonce)) throw new Error('Invalid local OIDC nonce')
  const { verifier, challenge } = createPkcePair()
  const payload: StatelessAuthState = {
    transactionId: input.transactionId,
    installationId: input.installationId,
    returnOrigin: input.returnOrigin,
    mode: electron ? 'electron' : 'web',
    ...(input.callbackUrl ? { callbackUrl: input.callbackUrl } : {}),
    ...(input.callbackSecret ? { callbackSecret: input.callbackSecret } : {}),
    nonce: input.nonce,
    verifier,
    expiresAt: Date.now() + Math.min(Math.max(input.ttlSeconds, 120), 900) * 1000
  }
  return { state: encrypt(JSON.stringify(payload)), nonce: input.nonce, challenge }
}

export const readStatelessState = (state: string): StatelessAuthState | null => {
  if (!state || state.length > 4096) return null
  try {
    const payload = JSON.parse(decrypt(state)) as Partial<StatelessAuthState>
    if (!payload || !UUID.test(payload.transactionId ?? '') || !UUID.test(payload.installationId ?? '') ||
        !isAllowedReturnOrigin(payload.returnOrigin ?? '') || typeof payload.nonce !== 'string' ||
        typeof payload.verifier !== 'string' || typeof payload.expiresAt !== 'number' || payload.expiresAt <= Date.now() ||
        (payload.mode !== 'web' && payload.mode !== 'electron')) return null
    if (payload.mode === 'electron') {
      if (typeof payload.callbackUrl !== 'string' || typeof payload.callbackSecret !== 'string' || !SECRET.test(payload.callbackSecret)) return null
      const callback = new URL(payload.callbackUrl)
      if (callback.protocol !== 'http:' || callback.hostname !== '127.0.0.1' || callback.pathname !== '/auth-broker-callback' || !callback.port || callback.search || callback.hash) return null
    }
    return payload as StatelessAuthState
  } catch {
    return null
  }
}

/** RS256 proof of the Google identity, scoped to one local installation/transaction. */
export const signIdentityAssertion = (
  state: StatelessAuthState,
  identity: { sub: string, email: string, name: string }
): string => {
  const now = Math.floor(Date.now() / 1000)
  const encode = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString('base64url')
  const header = encode({ alg: 'RS256', typ: 'JWT' })
  const claims = encode({
    iss: authConfig().serviceUrl,
    aud: state.installationId,
    sub: identity.sub,
    email: identity.email,
    email_verified: true,
    name: identity.name,
    transaction_id: state.transactionId,
    nonce: state.nonce,
    jti: randomUUID(),
    iat: now,
    exp: Math.min(now + 60, Math.floor(state.expiresAt / 1000))
  })
  const input = `${header}.${claims}`
  const signer = createSign('RSA-SHA256')
  signer.update(input)
  signer.end()
  return `${input}.${signer.sign(brokerSigningPrivateKey()).toString('base64url')}`
}

