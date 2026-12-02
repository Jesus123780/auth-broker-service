import type { Metadata } from 'next'
import type { ReactNode } from 'react'

export const metadata: Metadata = {
  title: 'Identity Broker',
  description: 'Central identity verification service'
}

export default function RootLayout({ children }: { children: ReactNode }) {
  return <html lang='es'><body style={{ margin: 0, fontFamily: 'system-ui, sans-serif' }}>{children}</body></html>
}
