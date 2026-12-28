//
// Created by Qwanwin
//

export const json = (status: number, body: Record<string, unknown>) =>
  new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json",
      "cache-control": "no-store",
    },
  });

export function constantTimeEqual(left: string, right: string): boolean {
  const length = Math.max(left.length, right.length);
  let mismatch = left.length ^ right.length;
  for (let i = 0; i < length; i++) {
    mismatch |= (left.charCodeAt(i % Math.max(left.length, 1)) || 0)
      ^ (right.charCodeAt(i % Math.max(right.length, 1)) || 0);
  }
  return mismatch === 0;
}


export function encodeBase64(value: Uint8Array): string {
  let raw = "";
  for (const byte of value) raw += String.fromCharCode(byte);
  return btoa(raw);
}

export function encodeBase64Url(value: Uint8Array): string {
  return encodeBase64(value).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

export function decodeBase64Url(value: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]{1,128}$/.test(value)) throw new Error("invalid nonce");
  const padded = value.replaceAll("-", "+").replaceAll("_", "/")
    + "=".repeat((4 - value.length % 4) % 4);
  return decodeBase64(padded);
}

export async function sha256(value: string | Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest(
    "SHA-256",
    typeof value === "string" ? new TextEncoder().encode(value) : value,
  ));
}

export async function hex(value: string | Uint8Array): Promise<string> {
  return Array.from(await sha256(value), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export function clientAllowed(request: Request): boolean {
  const expected = Deno.env.get("QPAIR_PUBLISHABLE_KEY")
    ?? Deno.env.get("SUPABASE_ANON_KEY") ?? "";
  const supplied = request.headers.get("apikey") ?? "";
  return expected.length >= 20 && constantTimeEqual(expected, supplied);
}

export function decodeBase64(value: string): Uint8Array {


  const normalized = value.replace(/\s+/g, "").replaceAll("-", "+").replaceAll("_", "/");
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(normalized) || normalized.length > 3_000_000) {
    throw new Error("invalid encoding");
  }
  const padded = normalized + "=".repeat((4 - normalized.length % 4) % 4);
  const raw = atob(padded);
  return Uint8Array.from(raw, (char) => char.charCodeAt(0));
}export function corsHeaders(request: Request): HeadersInit {
  const origin = request.headers.get("origin") ?? "";
  return {
    "access-control-allow-origin": origin || "*",
    "access-control-allow-methods": "POST, OPTIONS",
    "access-control-allow-headers": "authorization, apikey, content-type, idempotency-key",
    "vary": "origin",
  };
}

export async function requestIpHash(request: Request): Promise<string> {
  const salt = Deno.env.get("QPAIR_RATE_LIMIT_SALT") ?? "";
  if (salt.length < 32) throw new Error("server configuration unavailable");
  const ip = request.headers.get("cf-connecting-ip")
    ?? request.headers.get("x-real-ip")
    ?? request.headers.get("x-forwarded-for")?.split(",", 1)[0]?.trim()
    ?? "";
  if (!ip || ip.length > 128) throw new Error("client address unavailable");
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(salt), { name: "HMAC", hash: "SHA-256" }, false, ["sign"],
  );
  return Array.from(new Uint8Array(await crypto.subtle.sign(
    "HMAC", key, new TextEncoder().encode(ip),
  )), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export async function callServiceRpc(
  name: string,
  body: Record<string, unknown>,
): Promise<{ ok: boolean; data: unknown; status: number }> {
  const url = Deno.env.get("SUPABASE_URL") ?? "";
  const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "";
  if (!url || !serviceKey) throw new Error("server configuration unavailable");
  const response = await fetch(`${url.replace(/\/+$/, "")}/rest/v1/rpc/${name}`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      apikey: serviceKey,
      authorization: `Bearer ${serviceKey}`,
    },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(8_000),
  });
  let data: unknown = null;
  try {
    data = await response.json();
  } catch {

  }
  return { ok: response.ok, data, status: response.status };
}

export function privateKeyBytes(value: string): Uint8Array {
  const trimmed = value.trim();
  if (!trimmed) throw new Error("server configuration unavailable");
  if (!trimmed.includes("-----BEGIN")) return decodeBase64(trimmed);
  const match = trimmed.match(
    /^-----BEGIN PRIVATE KEY-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END PRIVATE KEY-----$/,
  );
  if (!match) throw new Error("server configuration unavailable");
  return decodeBase64(match[1]);
}

export async function signReceipt(canonical: string): Promise<string> {
  const privateKey = Deno.env.get("QPAIR_ACTIVATION_SIGNING_KEY") ?? "";
  const key = await crypto.subtle.importKey(
    "pkcs8",
    privateKeyBytes(privateKey),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return encodeBase64(new Uint8Array(await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(canonical),
  )));
}

export function hasLeadingZeroBits(hash: Uint8Array, bits: number): boolean {
  const bytes = Math.floor(bits / 8);
  const remaining = bits % 8;
  for (let i = 0; i < bytes; i++) if (hash[i] !== 0) return false;
  return remaining === 0 || (hash[bytes] >> (8 - remaining)) === 0;
}

export function packageNameValid(value: string): boolean {
  return value.length <= 200
    && /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/.test(value);
}

export function hashValid(value: string): boolean {
  return /^[a-f0-9]{64}$/.test(value);
}
