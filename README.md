# Identity Broker Service

Independent OAuth/OIDC service for local desktop and LAN installations. It verifies Google identity and returns a one-use identity result only to the local backend that created the transaction. It does not proxy application traffic.

The broker is **disabled by default**. `AUTH_BROKER_ENABLED` controls whether OAuth routes are enabled; `AUTH_BROKER_DATABASE_ENABLED` independently controls Postgres access. With the database flag `false` (or unset), no database connection or write is attempted, and database-dependent OAuth endpoints return `503 AUTH_BROKER_DATABASE_DISABLED`. The current OAuth transaction/claim flow requires storage, so Google login will not complete until a stateless flow is implemented or persistent storage is enabled. POS local password and QR authentication remain available independently.

## Architecture

```mermaid
flowchart LR
  U[Electron, phone, tablet, or browser] -->|HTTPS authorization| B[Identity Broker on Vercel]
  B -->|OIDC Authorization Code + PKCE| G[Google]
  G -->|form_post code| B
  L[Local POS backend] -->|outbound HTTPS: create transaction| B
  L -->|outbound HTTPS: claim once| B
  U -->|same-origin LAN request, dynamic host and port| L
  L -->|verify Google identity, invitation, store membership, roles; issue local session| DB[(Local application database)]
```

The Vercel service never opens a connection to an installation. The local backend makes outbound HTTPS requests to create and claim a transaction. Local HTTP, GraphQL, WebSocket, printer, and POS traffic stay on the existing LAN endpoints and OS-assigned ports.

```mermaid
sequenceDiagram
  participant Browser as Browser / Electron renderer
  participant Local as Local backend
  participant Broker as Identity Broker
  participant Google
  Browser->>Local: POST /api/auth/identity/start
  Local->>Local: Resolve invitation/store/email from local DB
  Local->>Broker: HTTPS create (installation, session, store, invite, expected email)
  Broker-->>Local: transaction id + HTTPS authorization URL
  Local-->>Browser: authorization URL + browser-only state
  Browser->>Broker: Open HTTPS authorization page
  Broker->>Google: Authorization Code + PKCE S256 + state + nonce
  Google-->>Broker: form_post authorization code
  Broker->>Google: Exchange code, verify OIDC token and invite email
  Browser->>Local: POST /api/auth/identity/complete (transaction, browser state)
  Local->>Broker: HTTPS claim with server-only one-time poll secret
  Broker-->>Local: ID token once, over HTTPS
  Local->>Local: Verify Google signature/audience/issuer/expiry; compare invitee; apply local authorization
  Local-->>Browser: Local session response + HttpOnly refresh cookie
```

## Components and trust boundaries

- **Broker**: Google OAuth client, PKCE, state, nonce, OIDC checks, encrypted short-lived transaction data, persistent Postgres, atomic one-time claim, rate limits, and expiry cleanup.
- **Local backend**: authoritative identity verification, invitation lookup and revalidation, account creation/linking, membership and role authorization, access/refresh session issuance, audit, and local database writes.
- **Browser**: gets an authorization URL and a random browser-state value in HTTPS/JSON responses. It never receives a Google ID token, poll secret, backend credential, or session token through a URL.
- **Installation**: has a persistent installation UUID and a 48-byte secret encrypted using the OS secure-storage facility by Electron. The broker pins the secret hash on first use and requires proof on subsequent transactions. Each transaction also binds a random session UUID, store, purpose, invitation reference, and (for invitations) expected email.

Google login through the broker requires Internet. Local email/password and QR flows remain separate and do not depend on this service.

## Endpoints

| Method and path | Caller | Purpose |
|---|---|---|
| `GET /api/health` | Monitoring | Liveness only; does not disclose configuration |
| `POST /api/v1/transactions` | Local backend | Create a persistent, short-lived transaction |
| `GET /authorize/:transactionId` | Browser/system browser | Start Google OIDC with PKCE, state, nonce, and browser binding |
| `POST /oauth/callback` | Google | Exchange authorization code and verify OIDC identity |
| `POST /api/v1/transactions/:transactionId/claim` | Local backend only | Atomically claim the verified ID token once |
| `POST /api/v1/transactions/:transactionId/cancel` | Local backend only | Cancel an unclaimed transaction |
| `POST /api/cron/purge` | Vercel Cron | Remove expired rows and old rate-limit buckets |

Local backend integration:

| Method and path | Purpose |
|---|---|
| `POST /api/auth/identity/start` | Validate optional invitation locally, then create broker transaction |
| `POST /api/auth/identity/complete` | Poll/claim from broker, verify again locally, issue normal local session |

## Environment variables

Copy `.env.example` to `.env.local` for local development. Never commit secrets.

| Variable | Required | Description |
|---|---|---|
| `AUTH_SERVICE_URL` | Yes | Canonical HTTPS origin, initially `https://auth-broker-service.vercel.app`; use the production custom domain later without code changes |
| `GOOGLE_CLIENT_ID` | Yes | Google OAuth **Web application** client ID; the only authorized redirect is `${AUTH_SERVICE_URL}/oauth/callback` |
| `GOOGLE_CLIENT_SECRET` | Yes | Web OAuth client secret, stored only in Vercel/backend secret stores |
| `AUTH_BROKER_ENABLED` | No | Defaults to `false`; enables the broker HTTP/OAuth endpoints. |
| `AUTH_BROKER_DATABASE_ENABLED` | No | Defaults to `false`; must be exactly `true` before the service will connect to Postgres. |
| `DATABASE_URL` | Only if database enabled | Persistent managed PostgreSQL URL (use the provider's pooled connection endpoint for Vercel runtime) |
| `AUTH_ENCRYPTION_KEY` | Only if database enabled | 32 cryptographically random bytes, hex encoded (64 hex characters); encrypts temporary transaction values |
| `CRON_SECRET` | Only if database enabled | Random secret for the Vercel expiry-cleanup endpoint |
| `AUTH_TRANSACTION_TTL_SECONDS` | No | Transaction lifetime; clamped to 120–900 seconds, default 600 |

The local backend uses `AUTH_BROKER_URL` (same canonical HTTPS origin), `POS_INSTALLATION_ID`, and `POS_INSTALLATION_SECRET`. Production Electron persists the UUID and encrypts the secret with macOS Keychain or Windows DPAPI through Electron `safeStorage`; it passes the decrypted secret only to the local backend child process. The broker stores only the secret hash and rejects later requests with a different secret. For local app development, point the URL to the deployed HTTPS Preview or stable Vercel URL; local `next dev` is for unit/type checks because the cross-site callback requires Secure cookies. Set the broker client ID in the backend's `GOOGLE_CLIENT_IDS` allowlist as well so it accepts the broker-issued ID token audience.

Generate secrets locally with `openssl rand -hex 32` and `openssl rand -base64 32`. Do not use an OAuth client secret as `AUTH_ENCRYPTION_KEY`.

## Google Cloud setup

1. Create or select a Google Cloud project and configure the OAuth consent screen, audience, and support/contact details.
2. Create one OAuth client of type **Web application** and name it `POS web`.
3. Add exactly the canonical broker hostname to **Authorized JavaScript origins** only if Google requests it for the selected consent flow. Do not add LAN IPs, localhost POS ports, or wildcard ports.
4. Add exactly `${AUTH_SERVICE_URL}/oauth/callback` to **Authorized redirect URIs**. OAuth redirect URIs are exact-match.
5. Store the resulting client ID and secret in Vercel and the client ID in the local backend's `GOOGLE_CLIENT_IDS`. Never bundle the client secret in Electron or the frontend.
6. Use Google scopes `openid email profile`; the local backend requires `email_verified` and independently verifies the token.

## Database and deployment

To keep the database switched off, set `AUTH_BROKER_DATABASE_ENABLED=false` in Vercel. This guarantees no Postgres connections, but the current OAuth transaction flow will return `503 AUTH_BROKER_DATABASE_DISABLED` and Google login will not complete. To turn off the whole broker UI/API too, separately use `AUTH_BROKER_ENABLED=false`, `NEXT_PUBLIC_AUTH_BROKER_ENABLED=false`, and the local backend flag `AUTH_BROKER_ENABLED=false`. Local password/QR login remains operational either way. No database variables are needed while storage is off.

1. Create a Vercel project from this directory, named `auth-broker-service`, and connect a persistent Postgres provider from Vercel Marketplace. Do not use process memory as transaction storage.
2. Add all production variables above to Vercel (Production and Preview separately). Set `AUTH_SERVICE_URL` to the stable deployment domain.
3. Run `npm ci`, then `npm run db:migrate` against the production `DATABASE_URL` from a trusted deployment environment. The migration is additive and uses `migrations/001_auth_transactions.sql`.
4. Deploy with `vercel --prod` or the connected Git workflow. Configure the Google redirect URI to the final Vercel/custom domain before testing.
5. Set `AUTH_BROKER_URL` in the local backend and Electron packaging environment. Add the matching broker OAuth client ID to backend `GOOGLE_CLIENT_IDS`.
6. Verify `/api/health`, perform a login and invited-employee flow from a LAN phone, then confirm the broker has no public route to local services.

Vercel serverless instances share Postgres state. The connection pool is small and reused per warm instance; no correctness decision depends on a warm process. Transaction claims and rate limits use atomic database operations.

Invitation page URLs continue to use the current LAN IP and dynamically assigned gateway port. A network change does not rewrite a previously shared invitation URL; resend the invitation from the host after its LAN address changes. The identity transaction itself is tied to the installation and expires after the configured interval, regardless of IP/port changes. Separate installations have distinct persistent IDs and transaction IDs, so simultaneous stores do not share authentication results.

## Security controls and tests

- Authorization Code Flow, PKCE S256, cryptographically random OAuth `state`, OIDC `nonce`, one browser-binding cookie, exact redirect URI, strict HTTPS service origin, no-store responses, no referrer, CSP, and security headers.
- Google ID token verification checks signature through Google's JWKS, issuer, audience, expiry, nonce, subject, and verified email. The local backend repeats signature/audience/issuer/expiry/email verification before it creates or links an account.
- Invitation email, store, employee reference, and invitation validity come from the local database. Both broker and local backend compare the Google identity to the invitee email. Roles and sessions are never assigned by the broker.
- Poll credentials are generated by the local backend, stored hashed centrally, never sent to the browser, and consumed atomically once. Expired, denied, mismatched, claimed, and replayed transactions cannot return the token.
- Each installation's first transaction pins its high-entropy secret hash in Postgres. Knowing or spoofing an installation UUID is insufficient to create transactions for that installation.
- If the local backend restarts mid-flow, its in-flight browser binding is intentionally discarded and the user starts a fresh transaction; the central row expires and is purged. No recovery path weakens the one-use claim.
- Expected identity and transient credentials are encrypted at rest using AES-256-GCM. Rate limits and transaction records are persistent Postgres rows.
- CSRF is constrained by OAuth state, the `SameSite=None; Secure; HttpOnly` transaction cookie, local random browser state, same-origin local API calls, and existing backend CORS/CSRF controls. No user-supplied callback or redirect URL is accepted.
- Electron opens only the configured broker's `/authorize/<UUID>` URL in the OS browser. The Electron renderer and local web app do not receive a Google token via IPC.
- `npm test`: cryptographic encryption/decryption, tamper detection, hash and safe-equality tests. `npm run build`: production Next build and TypeScript compilation.

### LAN transport limitation

This integration does not change dynamic LAN addressing or the current local HTTP gateway. The existing session cookie is HttpOnly and SameSite constrained, and local API origins remain restricted, but plain HTTP on a shared Wi-Fi network cannot provide confidentiality against a LAN attacker who can observe or alter traffic. The broker's Internet-facing OAuth and ID-token handoff are HTTPS; the final local session response still follows the existing LAN transport. Before treating hostile/shared Wi-Fi as trusted, deploy a trusted HTTPS certificate for the LAN endpoint (including renewal and trust distribution to phones/tablets) or keep employee sign-in on a trusted private network. This service creates no tunnel and exposes no POS, database, GraphQL, or WebSocket port to the public Internet.

## Security test checklist

- [ ] Invalid/expired state, nonce, issuer, audience, signature, and `email_verified=false` are rejected.
- [ ] Wrong invited email is rejected by the broker and again by the local backend; no employee membership is activated.
- [ ] Replaying the callback, claim, browser state, or an expired transaction cannot issue another session.
- [ ] Missing/incorrect poll secret does not disclose transaction status or identity.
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
