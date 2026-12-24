//
// Created by Qwanwin
//

import {
  callServiceRpc,
  clientAllowed,
  corsHeaders,
  decodeBase64,
  hasLeadingZeroBits,
  hex,
  packageNameValid,
  requestIpHash,
  sha256,
  signReceipt,
} from "../_shared/protocol.ts";

const MAX_BODY_BYTES = 3 * 1024 * 1024;
const POW_BITS = 20;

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
  const length = Number(request.headers.get("content-length") ?? "0");
  if (!Number.isFinite(length) || length < 2 || length > MAX_BODY_BYTES) {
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

  const { buildId, appId, packageName, certSha256, buildHash, serverShareB64,
    programB64, programHash, timestamp, nonce, proof } = input;
  if (typeof buildId !== "string"
      || !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(buildId)
      || typeof appId !== "string" || appId.length < 1 || appId.length > 200
      || typeof packageName !== "string" || !packageNameValid(packageName)
      || typeof certSha256 !== "string" || !/^[a-f0-9]{64}$/.test(certSha256)
      || typeof buildHash !== "string" || !/^[a-f0-9]{64}$/.test(buildHash)
      || typeof serverShareB64 !== "string"
      || !Number.isSafeInteger(timestamp) || typeof timestamp !== "number"
      || Math.abs(Date.now() / 1000 - timestamp) > 300
      || typeof nonce !== "string" || !/^[A-Za-z0-9_-]{32}$/.test(nonce)
      || !Number.isSafeInteger(proof) || typeof proof !== "number" || proof < 0
      || request.headers.get("idempotency-key") !== buildId) {
    return reply(request, 400, { code: "invalid_request" });
  }

  let key: Uint8Array;
  let program: Uint8Array | null = null;
  try {
    key = decodeBase64(serverShareB64);
    if (key.length !== 32) throw new Error("invalid key");
    if (programB64 !== null && programB64 !== undefined) {
      if (typeof programB64 !== "string" || typeof programHash !== "string"
          || !/^[a-f0-9]{64}$/.test(programHash)) throw new Error("invalid program");
      program = decodeBase64(programB64);
      if (program.length > 2 * 1024 * 1024 || await hex(program) !== programHash) {
        throw new Error("invalid program");
      }
    } else if (programHash !== null && programHash !== undefined) {
      throw new Error("invalid program");
    }
  } catch {
    return reply(request, 400, { code: "invalid_request" });
  }

  const proofInput = `qpair-register-v1|${buildId}|${packageName}|${certSha256}|${buildHash}|${timestamp}|${nonce}|${proof}`;
  if (!hasLeadingZeroBits(await sha256(proofInput), POW_BITS)) {
    return reply(request, 400, { code: "proof_required" });
  }

  let ipHash: string;
  try {
    ipHash = await requestIpHash(request);
  } catch {
    return reply(request, 503, { code: "service_unavailable" });
  }
  const nonceHash = await hex(nonce);
  const rpc = await callServiceRpc("qpair_register_build", {
    p_build_id: buildId,
    p_app_id: appId,
    p_package_name: packageName,
    p_cert_sha256: certSha256,
    p_build_hash: buildHash,
    p_key_b64: serverShareB64,
    p_program_b64: programB64 ?? null,
    p_program_hash: programHash ?? null,
    p_ip_hash: ipHash,
    p_nonce_hash: nonceHash,
    p_timestamp: timestamp,
  });
  if (!rpc.ok) {
    const conflict = rpc.status === 409;
    return reply(request, conflict ? 409 : 429, {
      code: conflict ? "registration_conflict" : "registration_unavailable",
    });
  }

  const canonical = `qpair-register-v1\n${buildId}\n${packageName}\n${certSha256}\n${buildHash}\n${timestamp}\n${nonce}`;
  try {
    const signature = await signReceipt(canonical);
    return reply(request, 200, { registered: true, buildId, signature });
  } catch {
    return reply(request, 503, { code: "service_unavailable" });
  }
});
