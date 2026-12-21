-- QPair Supabase key flow.
-- Run this in Supabase SQL Editor for your project.
-- Flow: packer prints KEY_B64 -> store it here as key_b64 with a
-- license key (only its SHA-256 hash is stored) -> runtime calls
-- POST /rest/v1/rpc/qpair_get_key {p_app_id, p_license_key} with the
-- anon key -> RPC validates and returns key_b64.

create extension if not exists pgcrypto;

create table if not exists public.qpair_licenses (
  id uuid primary key default gen_random_uuid(),
  app_id text not null,
  license_key_hash text not null,
  key_b64 text not null,
  expires_at timestamptz,
  revoked boolean not null default false,
  max_uses integer,
  uses integer not null default 0,
  created_at timestamptz not null default now(),
  unique (app_id, license_key_hash)
);

-- No direct table access for anon/authenticated: RPC only.
alter table public.qpair_licenses enable row level security;
revoke all on table public.qpair_licenses from anon, authenticated;

create or replace function public.qpair_get_key(
  p_app_id text,
  p_license_key text
)
returns text
language plpgsql
security definer
set search_path = public
as $$
declare
  v_key text;
begin
  update public.qpair_licenses
  set uses = uses + 1
  where app_id = p_app_id
    and license_key_hash = encode(digest(p_license_key, 'sha256'), 'hex')
    and not revoked
    and (expires_at is null or expires_at > now())
    and (max_uses is null or uses < max_uses)
  returning key_b64 into v_key;

  if v_key is null then
    raise exception 'invalid, expired, revoked or exhausted license'
      using errcode = '28000';
  end if;

  return v_key;
end;
$$;

revoke all on function public.qpair_get_key(text, text) from public;
grant execute on function public.qpair_get_key(text, text) to anon;

-- Example insert (replace placeholders; run with service role / SQL editor):
-- insert into public.qpair_licenses (app_id, license_key_hash, key_b64, expires_at, max_uses)
-- values (
--  'my-app',
--  encode(digest('REPLACE-WITH-LICENSE-KEY', 'sha256'), 'hex'),
--  'REPLACE-WITH-KEY_B64-FROM-PACKER',
--  now() + interval '365 days',
--  null
-- );

-- Production note: key_b64 at rest should move to Supabase Vault /
-- pgsodium, and license issuance should be rate-limited at the edge.
-- A client that can decrypt can also extract the key in memory;
-- this is PairIP-style deterrence, not unbreakable DRM.
