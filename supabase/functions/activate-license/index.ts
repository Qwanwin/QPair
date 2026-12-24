//
// Created by Qwanwin
//

import {
  callServiceRpc,
  clientAllowed,
  corsHeaders,
  decodeBase64,
  decodeBase64Url,
  encodeBase64,
  encodeBase64Url,
  hex,
  packageNameValid,
  requestIpHash,
  signReceipt,
} from "../_shared/protocol.ts";

const MAX_BODY_BYTES = 16 * 1024;

function reply(request: Request, status: number, body: Record<string, unknown>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders(request), "content-type": "application/json", "cache-control": "no-store" },
  });
}

Deno.serve(async (request) => {
  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: corsHeaders(request) });
  }
  if (request.method !== "POST") return reply(request, 405, { code: "method_not_allowed" });
  if (!clientAllowed(request)) return reply(request, 401, { code: "client_not_allowed" });
  const contentLength = Number(request.headers.get("content-length") ?? "0");
  if (!Number.isFinite(contentLength) || contentLength < 2 || contentLength > MAX_BODY_BYTES) {
    return reply(request, 413, { code: "request_too_large" });
  }

  let input: Record<string, unknown>;
  try {
    const raw = await request.arrayBuffer();
    if (raw.byteLength > MAX_BODY_BYTES) return reply(request, 413, { code: "request_too_large" });
    const parsed: unknown = JSON.parse(new TextDecoder().decode(raw));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return reply(request, 400, { code: "invalid_request" });
    }
    input = parsed as Record<string, unknown>;
  } catch {
    return reply(request, 400, { code: "invalid_request" });
  }

  const { buildId, appId, packageName, certSha256, buildHash, deviceId,
    devicePublicKey, nonce, timestamp } = input;
  if (typeof buildId !== "string"
      || !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(buildId)
      || typeof appId !== "string" || appId.length < 1 || appId.length > 200
      || typeof packageName !== "string" || !packageNameValid(packageName)
      || typeof certSha256 !== "string" || !/^[a-f0-9]{64}$/.test(certSha256)
      || typeof buildHash !== "string" || !/^[a-f0-9]{64}$/.test(buildHash)
      || typeof deviceId !== "string" || !/^[a-f0-9]{64}$/.test(deviceId)
      || typeof devicePublicKey !== "string" || devicePublicKey.length > 2048
      || typeof nonce !== "string" || !/^[A-Za-z0-9_-]{32}$/.test(nonce)
      || typeof timestamp !== "number" || !Number.isSafeInteger(timestamp)
      || Math.abs(Date.now() / 1000 - timestamp) > 300) {
    return reply(request, 400, { code: "invalid_request" });
  }

  let publicKey: CryptoKey;
  let nonceBytes: Uint8Array;
  try {
    publicKey = await crypto.subtle.importKey(
      "spki",
      decodeBase64(devicePublicKey),
      { name: "ECDH", namedCurve: "P-256" },
      false,
      [],
    );
    nonceBytes = decodeBase64Url(nonce);
    if (nonceBytes.length !== 24) throw new Error("invalid nonce");
  } catch {
    return reply(request, 400, { code: "invalid_request" });
  }

  let ipHash: string;
  try {
    ipHash = await requestIpHash(request);
  } catch {
    return reply(request, 503, { code: "service_unavailable" });
  }
  const license = encodeBase64Url(crypto.getRandomValues(new Uint8Array(32)));
  const expiresAt = Math.floor(Date.now() / 1000) + 7 * 24 * 60 * 60;
  const [licenseHash, deviceIdHash, deviceKeyHash, nonceHash] = await Promise.all([
    hex(license),
    hex(deviceId),
    hex(decodeBase64(devicePublicKey)),
    hex(nonce),
  ]);
  const rpc = await callServiceRpc("qpair_activate_build", {
    p_build_id: buildId,
    p_app_id: appId,
    p_package_name: packageName,
    p_cert_sha256: certSha256,
    p_build_hash: buildHash,
    p_device_id_hash: deviceIdHash,
    p_device_key_hash: deviceKeyHash,
    p_license_hash: licenseHash,
    p_ip_hash: ipHash,
    p_nonce_hash: nonceHash,
    p_timestamp: timestamp,
  });
  if (!rpc.ok) {
    if (rpc.status === 401 || rpc.status === 403 || rpc.status === 404) {
      return reply(request, 403, { code: "activation_rejected" });
    }
    if (rpc.status === 409) return reply(request, 409, { code: "activation_replay" });
    const rpcCode = rpc.data && typeof rpc.data === "object"
      ? String((rpc.data as Record<string, unknown>).code ?? "")
      : "";
    if (rpc.status === 429 || rpcCode === "54000") {
      return reply(request, 429, { code: "activation_limited" });
    }
    console.error("activate rpc failed", rpc.status);
    return reply(request, 500, { code: "activation_failed" });
  }

  try {
    const ephemeral = await crypto.subtle.generateKey(
      { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"],
    );
    const shared = new Uint8Array(await crypto.subtle.deriveBits(
      { name: "ECDH", public: publicKey }, ephemeral.privateKey, 256,
    ));
    const aesKey = await crypto.subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: nonceBytes,
        info: new TextEncoder().encode("qpair-license-v1"),
      },
      await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]),
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt"],
    );
    shared.fill(0);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = new Uint8Array(await crypto.subtle.encrypt(
      { name: "AES-GCM", iv }, aesKey,
      new TextEncoder().encode(JSON.stringify({ license, expiresAt })),
    ));
    const ephemeralPublicKey = encodeBase64(new Uint8Array(
      await crypto.subtle.exportKey("spki", ephemeral.publicKey),
    ));
    const ivB64 = encodeBase64(iv);
    const ciphertextB64 = encodeBase64(ciphertext);
    const canonical = `qpair-license-v1\n${buildId}\n${packageName}\n${certSha256}\n${buildHash}\n${deviceId}\n${timestamp}\n${nonce}\n${expiresAt}\n${ephemeralPublicKey}\n${ivB64}\n${ciphertextB64}`;
    const signature = await signReceipt(canonical);
    return reply(request, 200, {
      ephemeralPublicKey,
      iv: ivB64,
      ciphertext: ciphertextB64,
      signature,
      timestamp,
      expiresAt,
      nonce,
    });
  } catch {
    return reply(request, 503, { code: "service_unavailable" });
  }
});
