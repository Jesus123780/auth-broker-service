# Identity Broker Service

Independent OAuth/OIDC service for local desktop and LAN installations. It verifies Google identity and returns a one-use identity result only to the local backend that created the transaction. It does not proxy application traffic.

The broker is **disabled by default**. Set `AUTH_BROKER_ENABLED=true` to enable the service and keep `AUTH_BROKER_DATABASE_ENABLED=false` for stateless operation. In this mode no PostgreSQL connection is attempted: short-lived OIDC state is AES-GCM sealed into an opaque state value, and the local POS backend owns the pending transaction and consumes its result once. The broker signs a short-lived RS256 identity assertion after verifying Google; the Google ID token stays inside Vercel and is never returned to the browser or POS. Local password and QR authentication remain independent.

## Architecture

```mermaid
flowchart LR
  U[Electron, phone, tablet, or browser] -->|HTTPS authorization| B[Identity Broker on Vercel]
  B -->|OIDC Authorization Code + PKCE| G[Google]
  G -->|form_post code| B
  L[Local POS backend] -->|outbound HTTPS: request sealed authorization state| B
  B -->|short-lived signed identity assertion| U
  U -->|POST result to local POS; dynamic LAN host and port| L
  L -->|verify broker assertion, invitation, store membership and roles; issue local session| DB[(Local application database)]
```

The Vercel service never opens a connection to an installation. The local backend makes an outbound HTTPS request to prepare the authorization URL; the user's browser returns the result to the same local origin. Local HTTP, GraphQL, WebSocket, printer, and POS traffic stay on the existing LAN endpoints and OS-assigned ports.

```mermaid
sequenceDiagram
  participant Browser as Browser / Electron renderer
  participant Local as Local backend
  participant Broker as Identity Broker
  participant Google
  Browser->>Local: POST /api/auth/identity/start
  Local->>Local: Resolve invitation/store/email from local DB
  Local->>Broker: HTTPS create sealed state (transaction ID, installation and callback)
  Broker-->>Local: transaction id + HTTPS authorization URL
  Local-->>Browser: authorization URL
  Browser->>Broker: Open HTTPS authorization page
  Broker->>Google: Authorization Code + PKCE S256 + state + nonce
  Google-->>Broker: form_post authorization code
  Broker->>Google: Exchange code and verify OIDC token/nonce
  Broker-->>Browser: signed assertion in postMessage or loopback POST body
  Browser->>Local: POST /api/auth/identity/complete (transaction, assertion)
  Local->>Local: Verify broker signature/issuer/audience/expiry/nonce; revalidate invitee; consume once
  Local-->>Browser: Local session response + HttpOnly refresh cookie
```

## Components and trust boundaries

- **Broker**: Google OAuth client, PKCE, encrypted short-lived state, nonce and OIDC checks. It stores no user, invitation, transaction, or Google-token data in stateless mode.
- **Local backend**: authoritative identity verification, invitation lookup and revalidation, account creation/linking, membership and role authorization, access/refresh session issuance, audit, and local database writes.
- **Browser**: gets an authorization URL and receives only a short-lived broker-signed assertion in a `postMessage` or form POST body. The Google ID token and client secret stay in Vercel. The local backend verifies the assertion and issues the application session.
- **Installation**: has a persistent installation UUID. The local backend binds each transaction to this installation and to its locally resolved invitation/session context. Vercel does not register installations in stateless mode.

Google login through the broker requires Internet. Local email/password and QR flows remain separate and do not depend on this service.

## Endpoints

| Method and path | Caller | Purpose |
|---|---|---|
| `GET /api/health` | Monitoring | Liveness only; does not disclose configuration |
| `POST /api/v1/transactions` | Local backend | Create an encrypted, stateless OIDC state and authorization URL |
| `GET /authorize/:transactionId?state=…` | Browser/system browser | Validate sealed state and start Google OIDC with PKCE and nonce |
| `POST /oauth/callback` | Google | Exchange authorization code and verify OIDC identity |
| `POST /api/v1/transactions/:transactionId/claim` | Legacy database mode | Atomically claim a result when database mode is explicitly enabled |
| `POST /api/v1/transactions/:transactionId/cancel` | Legacy database mode | Cancel a stored transaction |
| `POST /api/cron/purge` | Legacy database mode | Remove expired rows and old rate-limit buckets |

Local backend integration:

| Method and path | Purpose |
|---|---|
| `POST /api/auth/identity/start` | Validate optional invitation locally, then create broker transaction |
| `POST /api/auth/identity/complete` | Consume the locally pending result, verify again, issue normal local session |

## Environment variables

Copy `.env.example` to `.env.local` for local development. Never commit secrets.

| Variable | Required | Description |
|---|---|---|
| `AUTH_SERVICE_URL` | Yes | Canonical HTTPS origin, initially `https://auth-broker-service.vercel.app`; use the production custom domain later without code changes |
| `GOOGLE_CLIENT_ID` | Yes | Google OAuth **Web application** client ID; the only authorized redirect is `${AUTH_SERVICE_URL}/oauth/callback` |
| `GOOGLE_CLIENT_SECRET` | Yes | Web OAuth client secret, stored only in Vercel |
| `AUTH_BROKER_ENABLED` | No | Defaults to `false`; enables the broker HTTP/OAuth endpoints. |
| `AUTH_BROKER_DATABASE_ENABLED` | No | Keep `false` for stateless mode; Vercel does not access PostgreSQL. |
| `AUTH_STATE_ENCRYPTION_KEY` | Yes when broker is enabled | 32 random bytes, hex encoded (64 hex characters); seals short-lived PKCE and callback context into OAuth state. |
| `AUTH_BROKER_SIGNING_PRIVATE_KEY` | Yes when broker is enabled | RSA private PEM used only by Vercel to sign short-lived identity assertions. |
| `AUTH_BROKER_ALLOWED_RETURN_ORIGINS` | Hosted POS web only | Comma-separated exact HTTPS origins. Localhost and private LAN IPv4 origins with dynamic ports are accepted for installations. |
| `DATABASE_URL` | Legacy database mode only | PostgreSQL URL, unused when `AUTH_BROKER_DATABASE_ENABLED=false`. |
| `AUTH_ENCRYPTION_KEY` | Legacy database mode only | Encryption key for the stored-transaction flow. |
| `CRON_SECRET` | Legacy database mode only | Secret for expiry cleanup. |
| `AUTH_TRANSACTION_TTL_SECONDS` | No | Transaction lifetime; clamped to 120–900 seconds, default 600 |

The local backend uses `AUTH_BROKER_URL`, `AUTH_BROKER_SIGNING_PUBLIC_KEY`, and `POS_INSTALLATION_ID`. The public key is safe to embed in the desktop build; only the private key belongs in Vercel. Pending invitation, email, store, and purpose stay local. Electron receives the handoff through a temporary loopback listener on an OS-assigned port. For hosted POS web clients, add the exact HTTPS origin to `AUTH_BROKER_ALLOWED_RETURN_ORIGINS`.

Generate `AUTH_STATE_ENCRYPTION_KEY` with `openssl rand -hex 32`. Generate the signing pair with `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out broker-private.pem` and `openssl pkey -in broker-private.pem -pubout -out broker-public.pem`. Store the private PEM only in Vercel as `AUTH_BROKER_SIGNING_PRIVATE_KEY`; configure the base64-encoded public PEM in the POS environment/build as `AUTH_BROKER_SIGNING_PUBLIC_KEY`. Never package the private key.

## Google Cloud setup

1. Create or select a Google Cloud project and configure the OAuth consent screen, audience, and support/contact details.
2. Create one OAuth client of type **Web application** and name it `POS web`.
3. This server-side Authorization Code flow does not require a JavaScript origin for each POS installation. Do not add LAN IPs, localhost POS ports, or wildcard ports.
4. Add exactly `${AUTH_SERVICE_URL}/oauth/callback` to **Authorized redirect URIs**. OAuth redirect URIs are exact-match.
5. Store the resulting client ID and secret in Vercel. Never bundle the client secret in Electron or the frontend. The backend still needs `GOOGLE_CLIENT_IDS` only for any legacy direct-Google routes that remain enabled.
6. Use Google scopes `openid email profile`; the broker requires `email_verified` and signs only the verified identity claims.

## Database and deployment

For stateless operation, set `AUTH_BROKER_ENABLED=true`, keep `AUTH_BROKER_DATABASE_ENABLED=false`, and configure `AUTH_STATE_ENCRYPTION_KEY`, `AUTH_BROKER_SIGNING_PRIVATE_KEY`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and `AUTH_SERVICE_URL`. Health should report `{"status":"ok","mode":"stateless","database":"disabled"}`. No database migration, `DATABASE_URL`, or cleanup cron is needed. Enable the frontend build flag `NEXT_PUBLIC_AUTH_BROKER_ENABLED=true` and local backend `AUTH_BROKER_ENABLED=true` only after this version is deployed. Password/QR login remains available independently.

1. Add production variables to Vercel (Production and Preview separately): enable the broker, disable database, set its stable URL, rotated Google web client credentials, a fresh `AUTH_STATE_ENCRYPTION_KEY`, the RSA private signing key, and any hosted POS HTTPS return origins.
2. Keep Google's redirect URI exactly `${AUTH_SERVICE_URL}/oauth/callback`.
3. Deploy through Git or `vercel --prod`. Stateless mode needs no Postgres provider or migration.
4. Configure `AUTH_BROKER_URL`, `AUTH_BROKER_ENABLED=true`, and the client ID allowlist in the local backend. Set `NEXT_PUBLIC_AUTH_BROKER_ENABLED=true` before rebuilding/repackaging the frontend and Electron app.
5. Verify health, web popup, Electron system browser, employee invitation email matching, replay rejection, and a phone on the same LAN.

With the database disabled, Vercel serverless instances are stateless. The local POS owns the pending result and one-time consume. Apply Vercel platform/WAF rate limits because process-memory limits cannot be shared reliably across serverless instances.

Invitation page URLs continue to use the current LAN IP and dynamically assigned gateway port. A network change does not rewrite a previously shared invitation URL; resend the invitation from the host after its LAN address changes. The identity transaction itself is tied to the installation and expires after the configured interval, regardless of IP/port changes. Separate installations have distinct persistent IDs and transaction IDs, so simultaneous stores do not share authentication results.

## Security controls and tests

- Authorization Code Flow, PKCE S256, encrypted unpredictable OAuth `state`, OIDC `nonce`, exact redirect URI, strict HTTPS service origin, no-store responses, no referrer, CSP, and security headers.
- The broker verifies Google's ID-token signature, issuer, audience, expiry, nonce, subject, and verified email. It returns only a short-lived RS256 assertion; the local backend verifies the broker key, issuer, installation audience, expiry, transaction ID, nonce, and email before account/session work.
- Invitation email, store, employee reference, and invitation validity come from the local database. The backend compares the broker-verified Google email to the invitee email. Roles and sessions are never assigned by the broker.
- The POS backend keeps the transaction locally and consumes its transaction ID once before account/session work. Expired, invitation-mismatched, and replayed results are rejected locally.
- Stateless state is AES-256-GCM sealed and expires within 15 minutes. Google ID tokens never leave Vercel; the short-lived broker assertion travels only in a POST body or `postMessage`, never in URLs or fragments.
- Return origins are limited to private LAN/loopback or explicitly configured HTTPS origins. Electron uses an ephemeral `127.0.0.1` listener with a random capability delivered only in the POST body.
- The Vercel broker stores no transaction, invitation, or Google-token data when its database flag is false. There is no central replay database; the POS backend rejects second use of its local transaction.
- Electron opens only the configured broker's `/authorize/<UUID>?state=…` URL in the OS browser. A temporary loopback listener accepts a one-time POST handoff; neither Google tokens nor assertions are placed in callback URLs.
- `npm test`: cryptographic encryption/decryption, tamper detection, hash and safe-equality tests. `npm run build`: production Next build and TypeScript compilation.

### LAN transport limitation

This integration does not change dynamic LAN addressing or the current local HTTP gateway. The existing session cookie is HttpOnly and SameSite constrained, and local API origins remain restricted, but plain HTTP on a shared Wi-Fi network cannot provide confidentiality against a LAN attacker who can observe or alter traffic. The broker's Internet-facing OAuth and ID-token handoff are HTTPS; the final local session response still follows the existing LAN transport. Before treating hostile/shared Wi-Fi as trusted, deploy a trusted HTTPS certificate for the LAN endpoint (including renewal and trust distribution to phones/tablets) or keep employee sign-in on a trusted private network. This service creates no tunnel and exposes no POS, database, GraphQL, or WebSocket port to the public Internet.

## Security test checklist

- [ ] Invalid/expired state, nonce, issuer, audience, signature, and `email_verified=false` are rejected.
- [ ] Wrong invited email is rejected by the broker and again by the local backend; no employee membership is activated.
- [ ] Replaying a broker assertion or submitting it to a different installation/transaction cannot issue another session.
- [ ] Invalid broker signature, issuer, audience, nonce, expiry, or transaction ID is rejected.
- [ ] Untrusted origins, malformed transaction IDs, external redirects, and non-HTTPS production service URLs are rejected.
- [ ] Two installations and two stores can authenticate concurrently without transaction crossover.
- [ ] Network loss leaves password/QR login available; it does not create an unauthenticated fallback.
- [ ] LAN invitation URLs use the current host and OS-assigned port; disabling LAN still blocks other devices.
- [ ] Test refresh-cookie behavior, employee invitation acceptance, role authorization, audit entries, logout/revocation, WebSockets, and printers after integration.
- [ ] Test Electron system-browser behavior on Windows and macOS; test phone/tablet browser behavior on the same Wi-Fi.

## Implementation checklist

- [ ] Provision Vercel project, persistent Postgres, and production secrets.
- [ ] Add the one broker HTTPS callback URI to Google Cloud.
- [ ] Set the broker URL and Google audience allowlist in the local backend packaging configuration.
- [ ] Ensure Electron persists the installation UUID across updates and OS restarts.
- [ ] Deploy and verify database migration before enabling the broker login button in a release.
- [ ] Keep existing password and QR flows enabled for offline operation.
- [ ] Complete the LAN HTTPS decision for environments where Wi-Fi is not trusted.

### Google en Electron empaquetado

El backend local pide al broker una transacción y valida que la respuesta apunte al origen de `AUTH_BROKER_URL`, a `/authorize/{transactionId}` y tenga un único parámetro `state`. En los binarios locales de `pkg@5.8.1` (Node 16.16), `URLSearchParams.size` es `undefined`: una URL válida terminaba en `502 IDENTITY_BROKER_UNAVAILABLE`. El backend ahora cuenta los parámetros por iteración, compatible con Node 16 y con Node 22 (objetivo actual del CI). Un binario Node 22 que muestre el mismo mensaje requiere comprobar el origen efectivo, la ruta y los parámetros devueltos.

Electron abre esa URL en el navegador del sistema. Google usa como redirect URI el valor exacto de `AUTH_SERVICE_URL` más `/oauth/callback`. El broker valida estado sellado, PKCE, nonce e identidad de Google y firma una aserción RS256 de vida corta. En escritorio, el navegador hace un POST de vuelta al listener de Electron, enlazado únicamente a la interfaz loopback IPv4 en un puerto asignado por el SO. Electron verifica el secreto del callback y entrega el resultado al renderer por IPC. En web el popup usa `postMessage` con el origen de retorno exacto. El backend verifica la firma, el emisor, la instalación, el nonce y la transacción antes de consumirla y completar la sesión.

Para verificar la configuración, `AUTH_BROKER_URL` en Electron y el backend debe coincidir con el origen canónico de `AUTH_SERVICE_URL` del broker y con el emisor de la aserción. Configura el redirect URI exacto en el cliente web de Google. `AUTH_BROKER_ALLOWED_RETURN_ORIGINS` admite orígenes HTTPS exactos para POS web alojado; loopback y LAN privada HTTP tienen sus reglas de origen y admiten puertos dinámicos. El puerto del callback tampoco se registra en Google. El bundle Next debe tener `NEXT_PUBLIC_AUTH_BROKER_ENABLED=true` y el backend debe recibir `AUTH_BROKER_ENABLED=true` y la clave pública correspondiente al broker. `AUTH_STATE_ENCRYPTION_KEY`, la clave privada de firma y `GOOGLE_CLIENT_SECRET` pertenecen al servidor del broker.

#### Probar reutilizando Electron empaquetado

Cierra otras instancias. Los ejemplos usan la carpeta desempaquetada existente en `dist`. También puedes usar el ejecutable de una instalación existente ajustando la ruta. `POS_BACKEND_EXECUTABLE` es la opción de soporte de Electron para ejecutar el nuevo binario con el renderer y el proceso principal ya empaquetados. Usa una cuenta Google habilitada para el POS de pruebas. Ejecuta `pkg` desde una copia de trabajo sin `.env` con secretos, ya que el empaquetado local incluye ese archivo si existe. Carga la configuración privada de pruebas en el entorno de ejecución.

macOS (arm64 o x64):

```sh
cd /Volumes/Externo/projects/front-back-server
arch="$(node -p 'process.arch')"
npm run prepare-build
npm run "build:pkg:mac-${arch}"
backend="$PWD/dist/front-back-server-mac-${arch}"
cd ../front-admin-storev2
app_dir=dist/mac
if [ "$arch" = arm64 ]; then app_dir=dist/mac-arm64; fi
NODE_ENV=production ALLOW_UNAUTHENTICATED_DEMO=false AUTH_BROKER_ENABLED=true POS_BACKEND_EXECUTABLE="$backend" \
  "./$app_dir/NextJSElectronJ.app/Contents/MacOS/NextJSElectronJ"
```

Windows x64 (PowerShell, desde el checkout del backend):

```powershell
npm run prepare-build
npm run build:pkg
$env:POS_BACKEND_EXECUTABLE = (Resolve-Path .\dist\front-back-server.exe).Path
$env:NODE_ENV = 'production'
$env:ALLOW_UNAUTHENTICATED_DEMO = 'false'
$env:AUTH_BROKER_ENABLED = 'true'
Set-Location ..\front-admin-storev2
& .\dist\win-unpacked\NextJSElectronJ.exe
Remove-Item Env:POS_BACKEND_EXECUTABLE, Env:NODE_ENV, Env:ALLOW_UNAUTHENTICATED_DEMO, Env:AUTH_BROKER_ENABLED
```

Si todavía no tienes la carpeta de Electron desempaquetada, en `front-admin-storev2` ejecuta `npm run package:desktop -- --dir` en el SO de destino con las variables de compilación indicadas. El comando genera la app ejecutable sin NSIS, DMG ni ZIP.

Pulsa **Continuar con Google**. Comprueba que `POST /api/auth/identity/start` devuelva 201, se abra Google en el navegador y, después de autenticarte, el navegador confirme la recepción y `POST /api/auth/identity/complete` devuelva 200 con la sesión iniciada. Repite el flujo en web y verifica que el popup se cierre al devolver el resultado. Para probar cancelación, cancela en Google y confirma que Electron permita reintentar. Mantén el secreto del callback, el estado y la aserción fuera de capturas y registros.

#### Verificación del cambio

- El servicio anterior rechazó la respuesta del broker real en Node 16.16.0. El servicio corregido aceptó las transacciones web y de escritorio en ese mismo runtime.
- En la misma copia de Electron empaquetada en macOS arm64, el backend anterior devolvió 502 y el corregido devolvió 201. El broker redirigió a Google y el retorno de cancelación llegó al renderer por IPC. El listener rechazó un secreto incorrecto con 403.
- Las pruebas automatizadas cubren la validación de la URL, el flujo del renderer web y de Electron, el ciclo de vida del runtime y la verificación de aserciones. La creación de una sesión de producción con una cuenta Google real y la ejecución del artefacto Windows quedan pendientes de comprobación.
