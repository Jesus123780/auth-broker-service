import { createHash, randomBytes } from 'node:crypto'

export interface GoogleVerifiedIdentity {
  sub: string
  email: string
  name: string
}

export const createPkcePair = (): { verifier: string, challenge: string } => {
  const verifier = randomBytes(48).toString('base64url')
  const challenge = createHash('sha256').update(verifier).digest('base64url')
  return { verifier, challenge }
}

export const validateGoogleIdentity = (
  claims: Record<string, unknown> | undefined,
  input: { clientId: string, nonce: string, nowSeconds?: number }
): GoogleVerifiedIdentity => {
  const nowSeconds = input.nowSeconds ?? Math.floor(Date.now() / 1000)
  const email = typeof claims?.email === 'string' ? claims.email.trim().toLowerCase() : ''
  const aud = claims?.aud
  if (
    typeof claims?.sub !== 'string' || !claims.sub ||
    !email ||
    claims.email_verified !== true ||
    claims.nonce !== input.nonce ||
    (claims.iss !== 'accounts.google.com' && claims.iss !== 'https://accounts.google.com') ||
    aud !== input.clientId ||
    typeof claims.exp !== 'number' || claims.exp <= nowSeconds
  ) {
    throw new Error('Invalid verified Google identity')
  }
  return {
    sub: claims.sub,
    email,
    name: typeof claims.name === 'string' ? claims.name : email
  }
}
