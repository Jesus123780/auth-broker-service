import { createCipheriv, createDecipheriv, createHash, randomBytes, timingSafeEqual } from 'node:crypto'

import { authEncryptionKey } from './config'

export const randomSecret = (bytes = 32): string => randomBytes(bytes).toString('base64url')

export const hash = (value: string): string => createHash('sha256').update(value).digest('hex')

export const safeEqualHash = (expectedHash: string, value: string): boolean => {
  const expected = Buffer.from(expectedHash, 'hex')
  const actual = Buffer.from(hash(value), 'hex')
  return expected.length === actual.length && timingSafeEqual(expected, actual)
}

export const encrypt = (value: string): string => {
  const iv = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', authEncryptionKey(), iv)
  const ciphertext = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()])
  return [iv, cipher.getAuthTag(), ciphertext].map(part => part.toString('base64url')).join('.')
}

export const decrypt = (value: string): string => {
  const [ivValue, tagValue, ciphertextValue] = value.split('.')
  if (!ivValue || !tagValue || !ciphertextValue) throw new Error('Invalid encrypted value')
  const decipher = createDecipheriv('aes-256-gcm', authEncryptionKey(), Buffer.from(ivValue, 'base64url'))
  decipher.setAuthTag(Buffer.from(tagValue, 'base64url'))
  return Buffer.concat([
    decipher.update(Buffer.from(ciphertextValue, 'base64url')),
    decipher.final()
  ]).toString('utf8')
}
