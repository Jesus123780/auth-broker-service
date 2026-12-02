export const dynamic = 'force-dynamic'

export default async function AuthCompletePage({ searchParams }: {
  searchParams: Promise<{ result?: string }>
}) {
  const { result } = await searchParams
  const successful = result === 'success'
  const denied = result === 'denied'
  return (
    <main style={{ maxWidth: 520, margin: '12vh auto', padding: 32, fontFamily: 'system-ui, sans-serif' }}>
      <h1>{successful ? 'Autenticación completada' : denied ? 'Autenticación cancelada' : 'No se pudo completar'}</h1>
      <p>{successful
        ? 'Regresa a la aplicación. El servicio local terminará de validar el acceso e iniciar la sesión.'
        : denied
          ? 'Regresa a la aplicación para intentarlo de nuevo.'
          : 'Regresa a la aplicación e inicia el proceso nuevamente.'}</p>
      <p>Esta página no contiene ni comparte tokens de sesión.</p>
    </main>
  )
}
