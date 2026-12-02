import { beforeEach, describe, expect, it } from 'vitest'

import { decrypt, encrypt, hash, safeEqualHash } from './crypto'

describe('auth service cryptography', () => {
  beforeEach(() => {
    process.env.AUTH_ENCRYPTION_KEY = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'
  })

  it('encrypts temporary secrets with authenticated encryption', () => {
    const ciphertext = encrypt('temporary-google-id-token')
    expect(ciphertext).not.toContain('temporary-google-id-token')
    expect(decrypt(ciphertext)).toBe('temporary-google-id-token')
  })

  it('rejects ciphertext tampering', () => {
    const ciphertext = encrypt('sensitive')
    const [iv, tag, data] = ciphertext.split('.')
    const mutated = `${iv}.${tag}.${data.slice(0, -1)}${data.endsWith('A') ? 'B' : 'A'}`
    expect(() => decrypt(mutated)).toThrow()
  })

  it('compares one-way credential hashes without accepting a different secret', () => {
    const expected = hash('poll-secret')
    expect(safeEqualHash(expected, 'poll-secret')).toBe(true)
    expect(safeEqualHash(expected, 'other-secret')).toBe(false)
  })
})
