import { createHash } from 'node:crypto'

import { describe, expect, it } from 'vitest'

import { createPkcePair, validateGoogleIdentity } from './oidc'

const validClaims = {
  sub: 'google-subject',
  email: 'Employee@Example.com',
  email_verified: true,
  iss: 'https://accounts.google.com',
  aud: 'web-client-id',
  exp: 2_000_000_000,
  nonce: 'expected-nonce',
  name: 'Employee'
}

describe('OIDC transaction security', () => {
  it('creates a PKCE S256 challenge from a high-entropy verifier', () => {
    const pair = createPkcePair()
    expect(pair.verifier).toMatch(/^[A-Za-z0-9_-]{60,}$/)
    expect(pair.challenge).toBe(createHash('sha256').update(pair.verifier).digest('base64url'))
    expect(pair.challenge).not.toBe(pair.verifier)
  })

  it('accepts only a verified Google identity bound to issuer, audience, expiry, and nonce', () => {
    expect(validateGoogleIdentity(validClaims, { clientId: 'web-client-id', nonce: 'expected-nonce', nowSeconds: 1_900_000_000 }))
      .toEqual({ sub: 'google-subject', email: 'employee@example.com', name: 'Employee' })
  })

  it.each([
    ['issuer', { iss: 'https://attacker.example' }],
    ['audience', { aud: 'another-client' }],
    ['expiry', { exp: 1 }],
    ['nonce', { nonce: 'wrong' }],
    ['email verification', { email_verified: false }],
    ['subject', { sub: '' }]
  ])('rejects an invalid %s claim', (_label, override) => {
    expect(() => validateGoogleIdentity({ ...validClaims, ...override }, {
      clientId: 'web-client-id', nonce: 'expected-nonce', nowSeconds: 1_900_000_000
    })).toThrow()
  })
})
