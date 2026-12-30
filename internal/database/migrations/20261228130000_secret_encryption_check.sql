CREATE TABLE secret_encryption_check (
    singleton BOOLEAN PRIMARY KEY DEFAULT true CHECK (singleton),
    key_check BYTEA NOT NULL CHECK (octet_length(key_check) = 32)
);
