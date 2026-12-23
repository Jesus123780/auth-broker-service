import { createPrivateKey } from 'node:crypto'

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
  const name = process.env.AUTH_STATE_ENCRYPTION_KEY ? 'AUTH_STATE_ENCRYPTION_KEY' : 'AUTH_ENCRYPTION_KEY'
  const raw = required(name)
  if (!/^[a-f0-9]{64}$/i.test(raw)) throw new Error(`${name} must be 32 bytes encoded as 64 hexadecimal characters`)
  const key = Buffer.from(raw, 'hex')
  if (key.length !== 32) throw new Error(`${name} must be 32 bytes encoded as hex`)
  return key
}

/** Private RS256 key used to sign short-lived identity assertions for local POS backends. */
export const brokerSigningPrivateKey = () => {
  const value = required('AUTH_BROKER_SIGNING_PRIVATE_KEY').replaceAll('\\n', '\n')
  const key = createPrivateKey(value)
  if (key.asymmetricKeyType !== 'rsa' || (key.asymmetricKeyDetails?.modulusLength ?? 0) < 2048) {
    throw new Error('AUTH_BROKER_SIGNING_PRIVATE_KEY must be an RSA key with at least 2048 bits')
  }
  return key
}

/** Loopback or private IPv4 (RFC 1918): the local POS and devices on its own network. */
const isLocalNetworkHost = (hostname: string): boolean => {
  const host = hostname.replace(/^\[|\]$/g, '').toLowerCase()
  if (host === 'localhost' || host === '127.0.0.1' || host === '::1') return true
  const octets = host.split('.').map(Number)
  if (octets.length !== 4 || octets.some(value => !Number.isInteger(value) || value < 0 || value > 255)) return false
  return octets[0] === 10 || (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31) || (octets[0] === 192 && octets[1] === 168)
}

/**
 * Strictly validates a browser return origin. The local POS network is allowed over HTTP
 * and HTTPS (a TLS front on the same private host is never weaker than plain HTTP there);
 * any other host needs HTTPS and an exact entry in AUTH_BROKER_ALLOWED_RETURN_ORIGINS.
 */
export const isAllowedReturnOrigin = (raw: string): boolean => {
  try {
    const url = new URL(raw)
    if (url.origin !== raw || url.username || url.password || url.pathname !== '/' || url.search || url.hash) return false
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return false
    if (isLocalNetworkHost(url.hostname)) return true
    if (url.protocol !== 'https:') return false
    const configured = (process.env.AUTH_BROKER_ALLOWED_RETURN_ORIGINS ?? '')
      .split(',').map(value => value.trim()).filter(Boolean)
    return configured.includes(url.origin)
  } catch {
    return false
  }
}

export const googleRedirectUri = (): string => `${authConfig().serviceUrl}/oauth/callback`

