ALTER TABLE oauth_client_details ADD COLUMN client_secret_metadata VARCHAR(2048);
ALTER TABLE oauth_client_details ADD COLUMN secret_version BIGINT DEFAULT 0 NOT NULL;
