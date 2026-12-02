import { afterEach, describe, expect, it } from 'vitest'

import { isAuthBrokerEnabled } from './config'
import { pool } from './db'

const original = process.env.AUTH_BROKER_ENABLED

afterEach(() => {
  if (original === undefined) delete process.env.AUTH_BROKER_ENABLED
  else process.env.AUTH_BROKER_ENABLED = original
})

describe('disabled broker mode', () => {
  it('is disabled unless explicitly enabled', () => {
    delete process.env.AUTH_BROKER_ENABLED
    expect(isAuthBrokerEnabled()).toBe(false)
  })

  it('refuses database access while disabled without requiring database configuration', () => {
    process.env.AUTH_BROKER_ENABLED = 'false'
    expect(() => pool()).toThrow('Authentication broker is disabled')
  })
})
