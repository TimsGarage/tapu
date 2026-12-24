-- +goose Up

CREATE TABLE oauth_refresh_tokens (
    id                  UUID PRIMARY KEY,
    token_hash          BYTEA NOT NULL,
    family_id           UUID NOT NULL,
    user_id             UUID NOT NULL
        REFERENCES users(id) ON DELETE CASCADE,
    oauth_client_id     UUID NOT NULL
        REFERENCES oauth_clients(id) ON DELETE CASCADE,
    service_id          UUID NOT NULL
        REFERENCES services(id) ON DELETE CASCADE,
    scope               TEXT NOT NULL,
    nonce               TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at          TIMESTAMPTZ NOT NULL,
    rotated_at          TIMESTAMPTZ,
    revoked_at          TIMESTAMPTZ,

    CONSTRAINT oauth_refresh_tokens_scope_not_empty
        CHECK (length(scope) > 0)
);

CREATE UNIQUE INDEX oauth_refresh_tokens_token_hash_unique
    ON oauth_refresh_tokens (token_hash);

CREATE INDEX oauth_refresh_tokens_family_index
    ON oauth_refresh_tokens (family_id);

CREATE INDEX oauth_refresh_tokens_expiration_index
    ON oauth_refresh_tokens (expires_at);

CREATE INDEX oauth_refresh_tokens_user_index
    ON oauth_refresh_tokens (user_id);

-- +goose Down

DROP TABLE oauth_refresh_tokens;
