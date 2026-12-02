const required = (name: string): string => {
  const value = process.env[name]?.trim()
  if (!value) throw new Error(`Missing configuration: ${name}`)
  return value
}

/** Fail closed by default: no OAuth transactions or database access until enabled. */
export const isAuthBrokerEnabled = (): boolean => process.env.AUTH_BROKER_ENABLED === 'true'

/** Database access is controlled independently from the HTTP/OAuth service. */
export const isAuthBrokerDatabaseEnabled = (): boolean => process.env.AUTH_BROKER_DATABASE_ENABLED === 'true'

export const authConfig = () => {
  if (!isAuthBrokerEnabled()) throw new Error('Authentication broker is disabled')
  const serviceUrl = new URL(required('AUTH_SERVICE_URL'))
  if (serviceUrl.protocol !== 'https:' && serviceUrl.hostname !== 'localhost') {
    throw new Error('AUTH_SERVICE_URL must use HTTPS')
  }
  if (serviceUrl.username || serviceUrl.password || serviceUrl.pathname !== '/' || serviceUrl.search || serviceUrl.hash) {
    throw new Error('AUTH_SERVICE_URL must be a canonical origin without credentials or path')
  }
  return {
    serviceUrl: serviceUrl.origin,
    googleClientId: required('GOOGLE_CLIENT_ID'),
    googleClientSecret: required('GOOGLE_CLIENT_SECRET'),
    databaseUrl: isAuthBrokerDatabaseEnabled() ? required('DATABASE_URL') : '',
    encryptionKey: authEncryptionKey(),
    transactionTtlSeconds: Math.min(Math.max(Number(process.env.AUTH_TRANSACTION_TTL_SECONDS) || 600, 120), 900)
  }
}

export const authEncryptionKey = (): Buffer => {
  const key = Buffer.from(required('AUTH_ENCRYPTION_KEY'), 'hex')
  if (key.length !== 32) throw new Error('AUTH_ENCRYPTION_KEY must be 32 bytes encoded as hex')
  return key
}

export const googleRedirectUri = (): string => `${authConfig().serviceUrl}/oauth/callback`
