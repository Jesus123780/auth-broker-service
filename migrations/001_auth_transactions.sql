CREATE TABLE IF NOT EXISTS auth_installations (
  installation_id UUID PRIMARY KEY,
  secret_hash CHAR(64) NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS auth_transactions (
  id UUID PRIMARY KEY,
  installation_id UUID NOT NULL,
  store_id VARCHAR(80),
  invitation_ref VARCHAR(120),
  session_id UUID NOT NULL,
  purpose VARCHAR(16) NOT NULL CHECK (purpose IN ('LOGIN', 'INVITATION')),
  expected_email_ciphertext TEXT,
  poll_secret_hash CHAR(64) NOT NULL,
  browser_state_hash CHAR(64) NOT NULL,
  oauth_state_hash CHAR(64),
  nonce_ciphertext TEXT,
  verifier_ciphertext TEXT,
  browser_binding_hash CHAR(64),
  id_token_ciphertext TEXT,
  status VARCHAR(24) NOT NULL CHECK (status IN (
    'CREATED', 'AUTH_PENDING', 'EXCHANGING', 'AUTHENTICATED',
    'IDENTITY_MISMATCH', 'DENIED', 'CLAIMED', 'CANCELLED', 'FAILED', 'EXPIRED'
  )),
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS auth_transactions_expiry_idx ON auth_transactions (expires_at);
CREATE INDEX IF NOT EXISTS auth_transactions_installation_created_idx ON auth_transactions (installation_id, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS auth_transactions_oauth_state_idx ON auth_transactions (oauth_state_hash) WHERE oauth_state_hash IS NOT NULL;

CREATE TABLE IF NOT EXISTS auth_rate_buckets (
  bucket_key CHAR(64) NOT NULL,
  window_start TIMESTAMPTZ NOT NULL,
  requests INTEGER NOT NULL,
  PRIMARY KEY (bucket_key, window_start)
);
