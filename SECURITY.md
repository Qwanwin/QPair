<!--
Created by Qwanwin
-->

# Security and limitations

## Zero-setup activation

- The packer registers package, signing-certificate fingerprint, build
  fingerprint, and server key share with the operator's Edge Function. It
  uses a time-bounded nonce, idempotency key, 20-bit proof-of-work, quotas,
  and a structured audit log (records are retained for 90 days). The server
  signs the registration receipt.
- First launch creates an EC device keypair; its private key is encrypted at
  rest with an AndroidKeyStore AES-GCM key. The server verifies build
  bindings, nonce freshness, device/IP velocity, and per-build device caps,
  then returns a seven-day license encrypted to that device key and signed
  by the operator's activation signing key. The runtime verifies both before
  storing the token. The existing native daily server-VM rotation, wrapped
  key response, replay checks, 72-hour non-strict offline cache, and strict
  mode remain in place.
- The database tables have RLS enabled and revoke anon/authenticated access.
  Only Edge Functions hold/use the Supabase service-role key. Public project
  URL, publishable key, and signing verification key are not secrets and are
  the only backend config baked into official releases. Never put the
  service-role key or activation signing private key in a JAR/APK.
- Operators may revoke one license or set `qpair_builds.revoked = true` to
  revoke a whole build. Monitor `qpair_zero_setup_audit` and
  `qpair_auto_activations`.

## Honest limits

With no account or user-held secret, the server cannot cryptographically
distinguish the legitimate owner from anyone else who has the packer JAR.
Anyone holding it can try to register their own build. Proof-of-work,
per-IP/package/certificate/build quotas, package/certificate/build/device
binding, device caps, short-lived licenses, velocity/replay/pooling
detection, audit, and revocation raise the cost and limit abuse; they do not
provide authenticated licensing or prove ownership of the source app.

A rooted or instrumented device can ultimately hook/bypass client checks or
extract decrypted code at runtime. The shell, obfuscation, signature checks,
native integrity VM, server key split, and license revocation increase
resistance and cost; they are not a guarantee against a determined reverse
engineer. The publishable/anon key is public by design. Test-license intent
extras are honored only in debuggable builds.

The old manual/admin registration path remains an optional compatibility
override. Its generated license is a bearer token; treat its output as
sensitive. The default zero-setup path does not print or require a license.
