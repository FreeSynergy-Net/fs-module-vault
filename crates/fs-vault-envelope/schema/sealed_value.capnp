@0xb5d6e1a3c2f49a71;

# The plaintext inside the age envelope of one vault value (RISK-vault M3, CUT-vault-door D9 / VA-M6).
# Vault-PRIVATE: this schema belongs to fs-vault-envelope and is not part of the public vault.capnp.
# Pattern: Value Object – what the vault compares after opening: which entry, which write, then the value.
struct SealedValue {
  # The 16 bytes of the entry's SecretId (a UUIDv7).
  id @0 :Data;
  # Grows by one on every write of the entry; also a column of the row (V3).
  version @1 :UInt64;
  # The secret itself. Never printed, never logged.
  value @2 :Data;
}
