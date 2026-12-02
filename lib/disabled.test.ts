import { afterEach, describe, expect, it } from 'vitest'

import { isAuthBrokerEnabled } from './config'
import { pool } from './db'

const original = process.env.AUTH_BROKER_ENABLED
const originalDatabase = process.env.AUTH_BROKER_DATABASE_ENABLED

afterEach(() => {
  if (original === undefined) delete process.env.AUTH_BROKER_ENABLED
  else process.env.AUTH_BROKER_ENABLED = original
  if (originalDatabase === undefined) delete process.env.AUTH_BROKER_DATABASE_ENABLED
  else process.env.AUTH_BROKER_DATABASE_ENABLED = originalDatabase
})

describe('disabled broker mode', () => {
  it('is disabled unless explicitly enabled', () => {
    delete process.env.AUTH_BROKER_ENABLED
    expect(isAuthBrokerEnabled()).toBe(false)
  })

  it('refuses database access while storage is disabled without requiring database configuration', () => {
    process.env.AUTH_BROKER_DATABASE_ENABLED = 'false'
    expect(() => pool()).toThrow('Authentication broker database is disabled')
  })
})
