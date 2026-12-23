import { generateKeyPairSync, verify } from 'node:crypto'

import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest'

import { createStatelessState, readStatelessState, signIdentityAssertion } from './stateless'

const keys = generateKeyPairSync('rsa', { modulusLength: 2048 })
const privateKey = keys.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()
const publicKey = keys.publicKey.export({ type: 'spki', format: 'pem' }).toString()
const previous = new Map<string, string | undefined>()
const envNames = [
  'AUTH_SERVICE_URL', 'AUTH_BROKER_ENABLED', 'AUTH_BROKER_DATABASE_ENABLED',
  'AUTH_STATE_ENCRYPTION_KEY', 'AUTH_BROKER_SIGNING_PRIVATE_KEY',
  'GOOGLE_CLIENT_ID', 'GOOGLE_CLIENT_SECRET', 'AUTH_BROKER_ALLOWED_RETURN_ORIGINS'
]

beforeAll(() => {
  for (const name of envNames) previous.set(name, process.env[name])
})

afterAll(() => {
  for (const name of envNames) {
    const value = previous.get(name)
    if (value === undefined) delete process.env[name]
    else process.env[name] = value
  }
})

beforeEach(() => {
  process.env.AUTH_SERVICE_URL = 'https://auth-broker-service.vercel.app'
  process.env.AUTH_BROKER_ENABLED = 'true'
  process.env.AUTH_BROKER_DATABASE_ENABLED = 'false'
  process.env.AUTH_STATE_ENCRYPTION_KEY = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'
  process.env.AUTH_BROKER_SIGNING_PRIVATE_KEY = privateKey
  process.env.GOOGLE_CLIENT_ID = 'google-web-client.apps.googleusercontent.com'
  process.env.GOOGLE_CLIENT_SECRET = 'test-client-secret'
  process.env.AUTH_BROKER_ALLOWED_RETURN_ORIGINS = 'https://pos.example.com'
})

const createState = (returnOrigin = 'http://192.168.40.3:62352') => createStatelessState({
  transactionId: '72129caf-fe12-467c-a3de-1a7a4f93454e',
  installationId: 'b0311d08-20bd-4e91-baf7-d32d34697685',
  returnOrigin,
  nonce: 'MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA',
  ttlSeconds: 600
})

describe('stateless OIDC handoff', () => {
  it('seals short-lived state for a dynamic private LAN origin without storing it centrally', () => {
    const { state } = createState()
    const opened = readStatelessState(state)
    expect(opened).toMatchObject({
      transactionId: '72129caf-fe12-467c-a3de-1a7a4f93454e',
      installationId: 'b0311d08-20bd-4e91-baf7-d32d34697685',
      returnOrigin: 'http://192.168.40.3:62352',
      mode: 'web'
    })
    expect(readStatelessState(`${state}tampered`)).toBeNull()
  })

  it('rejects unapproved public HTTP return origins but permits configured HTTPS origins', () => {
    expect(() => createState('http://attacker.example.com')).toThrow()
    expect(readStatelessState(createState('https://pos.example.com').state)?.returnOrigin).toBe('https://pos.example.com')
  })

  it('permits HTTPS on the local POS network and still rejects unlisted public HTTPS origins', () => {
    for (const origin of ['https://192.168.10.10:3443', 'https://10.0.0.5:3443', 'https://172.16.4.2', 'https://localhost:3443']) {
      expect(readStatelessState(createState(origin).state)?.returnOrigin).toBe(origin)
    }
    for (const origin of [
      'https://attacker.example.com', 'https://192.168.10.10.attacker.example.com', 'https://172.32.0.1', 'https://8.8.8.8',
      'https://192.168.10.10:3443/path'
    ]) {
      expect(() => createState(origin)).toThrow()
    }
  })

  it('signs an RS256 identity assertion bound to installation, transaction and nonce', () => {
    const { state } = createState()
    const localState = readStatelessState(state)
    expect(localState).not.toBeNull()
    const assertion = signIdentityAssertion(localState!, {
      sub: 'google-subject-1', email: 'employee@example.com', name: 'Employee'
    })
    const [header, body, signature] = assertion.split('.')
    const input = `${header}.${body}`
    expect(verify('RSA-SHA256', Buffer.from(input), publicKey, Buffer.from(signature, 'base64url'))).toBe(true)
    const claims = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as Record<string, unknown>
    expect(claims).toMatchObject({
      iss: 'https://auth-broker-service.vercel.app',
      aud: 'b0311d08-20bd-4e91-baf7-d32d34697685',
      sub: 'google-subject-1',
      email: 'employee@example.com',
      email_verified: true,
      transaction_id: '72129caf-fe12-467c-a3de-1a7a4f93454e',
      nonce: localState?.nonce
    })
    expect(claims.exp).toBeLessThanOrEqual(Math.floor((localState?.expiresAt ?? 0) / 1000))
  })
})
