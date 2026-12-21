# Security

- Redeploy supabase/schema.sql; v1 RPC is dropped.
- Set expected_sig_hash/expected_build_hash per license.
- Rotate any license/key ever released via v1.
- License is a bearer secret; caps/hash binding limit abuse
  but do not replace Play Integrity attestation.
- Test-license extras are debuggable-build only.
- Packer stdout contains license/key_b64: treat as secret.
