import { NextResponse } from 'next/server'

export const json = (body: unknown, status = 200): NextResponse =>
  NextResponse.json(body, {
    status,
    headers: {
      'Cache-Control': 'no-store, private',
      'Pragma': 'no-cache',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer'
    }
  })

export const safeError = (code: string, status: number): NextResponse => json({ error: code }, status)

export const bearer = (request: Request): string | null => {
  const match = /^Bearer ([A-Za-z0-9_-]{40,100})$/.exec(request.headers.get('authorization') ?? '')
  return match?.[1] ?? null
}
