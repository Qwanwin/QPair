-- QPair Supabase key flow v2 (PairIP-style device-bound licensing).
-- Run this in the Supabase SQL Editor. It is idempotent and migrates a v1
-- install in place.
--
-- Flow: packer prints a server key share + a license key -> store the share
-- here (key_b64) and give the license to the user (only its SHA-256 hash is
-- stored). The app POSTs /rest/v1/rpc/qpair_get_key_v2
-- {p_app_id, p_license_key, p_device_id, p_platform} with the anon key.
-- The RPC validates license/expiry/revocation, binds the activation to the
-- (hashed) device id with a max_devices cap, and returns the server share
-- WRAPPED for that device+license (HMAC-SHA256 keystream). The native layer
-- unwraps it and XORs it with the pack-time native share; neither share
-- alone, nor the wire response alone, can decrypt the app.
--
-- v1 note: qpair_get_key returned the share in plain form and counted every
-- launch against max_uses. Its anon grant is revoked below; old builds must
-- be re-packed. max_uses is kept only as launch telemetry in v2.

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

alter table public.qpair_licenses
  add column if not exists max_devices integer default 5,
  add column if not exists last_used_at timestamptz,
  add column if not exists updated_at timestamptz not null default now(),
  add column if not exists note text;

comment on column public.qpair_licenses.key_b64 is
  'Server key share (base64, 32 bytes). Payload key = share XOR native share.';
comment on column public.qpair_licenses.max_devices is
  'Max distinct devices per license. NULL = unlimited (set explicitly).';

create table if not exists public.qpair_activations (
  id uuid primary key default gen_random_uuid(),
  license_id uuid not null references public.qpair_licenses(id) on delete cascade,
  device_id_hash text not null,
  platform text,
  first_seen_at timestamptz not null default now(),
  last_seen_at timestamptz not null default now(),
  unique (license_id, device_id_hash)
);

create table if not exists public.qpair_attempts (
  id bigint generated always as identity primary key,
  app_id text not null,
  license_key_hash text not null,
  success boolean not null,
  attempted_at timestamptz not null default now()
);

create index if not exists qpair_activations_license_idx
  on public.qpair_activations (license_id);
create index if not exists qpair_attempts_lookup_idx
  on public.qpair_attempts (app_id, license_key_hash, attempted_at desc);

-- No direct table access for anon/authenticated; only the RPCs below,
-- running as the table owner (security definer), may read licenses.
alter table public.qpair_licenses enable row level security;
alter table public.qpair_activations enable row level security;
alter table public.qpair_attempts enable row level security;
revoke all on public.qpair_licenses from anon, authenticated;
revoke all on public.qpair_activations from anon, authenticated;
revoke all on public.qpair_attempts from anon, authenticated;

create or replace function public.qpair_touch_updated_at()
returns trigger
language plpgsql
as $$
begin
  new.updated_at := now();
  return new;
end;
$$;

drop trigger if exists qpair_licenses_touch on public.qpair_licenses;
create trigger qpair_licenses_touch
  before update on public.qpair_licenses
  for each row execute function public.qpair_touch_updated_at();

create or replace function public.qpair_get_key_v2(
  p_app_id text,
  p_license_key text,
  p_device_id text default '',
  p_platform text default ''
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_license public.qpair_licenses%rowtype;
  v_hash text;
  v_device_hash text;
  v_device_count integer;
  v_key bytea;
  v_nonce bytea;
  v_derive bytea;
  v_stream bytea;
  v_wrapped bytea;
  v_recent_failures integer;
  i integer;
begin
  if p_app_id is null or length(p_app_id) < 1 or length(p_app_id) > 200
     or p_license_key is null or length(p_license_key) < 8
     or length(p_license_key) > 512 then
    raise exception 'invalid license' using errcode = '28000';
  end if;
  p_device_id := coalesce(p_device_id, '');
  p_platform := left(coalesce(p_platform, ''), 64);

  v_hash := encode(digest(p_license_key, 'sha256'), 'hex');

  -- Brute-force brake: too many recent failures for this license hash.
  select count(*) into v_recent_failures
    from public.qpair_attempts
   where app_id = p_app_id and license_key_hash = v_hash and not success
     and attempted_at > now() - interval '1 hour';
  if v_recent_failures >= 30 then
    raise exception 'too many attempts, try again later' using errcode = '53400';
  end if;

  select * into v_license
    from public.qpair_licenses
   where app_id = p_app_id and license_key_hash = v_hash
   for update;

  if not found or v_license.revoked
     or (v_license.expires_at is not null and v_license.expires_at <= now()) then
    insert into public.qpair_attempts (app_id, license_key_hash, success)
    values (p_app_id, v_hash, false);
    raise exception 'invalid license' using errcode = '28000';
  end if;

  -- Device binding (PairIP-style): first sight of a device consumes a slot,
  -- later launches from the same device are free.
  if length(p_device_id) > 0 then
    v_device_hash := encode(digest(p_device_id, 'sha256'), 'hex');
    if not exists (
      select 1 from public.qpair_activations
       where license_id = v_license.id and device_id_hash = v_device_hash
    ) then
      select count(*) into v_device_count
        from public.qpair_activations where license_id = v_license.id;
      if v_license.max_devices is not null
         and v_device_count >= v_license.max_devices then
        insert into public.qpair_attempts (app_id, license_key_hash, success)
        values (p_app_id, v_hash, false);
        raise exception 'license device limit reached' using errcode = '28000';
      end if;
    end if;
    insert into public.qpair_activations (license_id, device_id_hash, platform)
    values (v_license.id, v_device_hash, p_platform)
    on conflict (license_id, device_id_hash)
    do update set last_seen_at = now(), platform = excluded.platform;
  end if;

  v_key := decode(v_license.key_b64, 'base64');
  if octet_length(v_key) <> 32 then
    raise exception 'server key misconfigured' using errcode = 'XX000';
  end if;

  -- Wrap for this license+device: derive = HMAC(license, app_id|device_id),
  -- stream = HMAC(derive, nonce || 0x00), wrapped = share XOR stream.
  -- Must match nativeFetchKey in runtime/src/main/cpp/qpair_native.cpp.
  v_nonce := gen_random_bytes(16);
  v_derive := hmac(convert_to(p_app_id || '|' || p_device_id, 'UTF8'),
                   convert_to(p_license_key, 'UTF8'), 'sha256');
  v_stream := hmac(v_nonce || '\x00'::bytea, v_derive, 'sha256');
  v_wrapped := v_key;
  for i in 0..31 loop
    v_wrapped := set_byte(v_wrapped, i, get_byte(v_key, i) # get_byte(v_stream, i));
  end loop;

  update public.qpair_licenses
     set uses = uses + 1, last_used_at = now()
   where id = v_license.id;
  insert into public.qpair_attempts (app_id, license_key_hash, success)
  values (p_app_id, v_hash, true);
  -- Opportunistic prune so the attempts table stays small.
  delete from public.qpair_attempts where attempted_at < now() - interval '7 days';

  return jsonb_build_object(
    'wrapped_key_b64', encode(v_wrapped, 'base64'),
    'nonce_b64', encode(v_nonce, 'base64'),
    'expires_at', v_license.expires_at
  );
end;
$$;

revoke all on function public.qpair_get_key_v2(text, text, text, text) from public;
grant execute on function public.qpair_get_key_v2(text, text, text, text)
  to anon, authenticated;

-- v1 RPC kept for rollback reference only; anon access is revoked because it
-- returned the share unwrapped and bypassed device binding.
create or replace function public.qpair_get_key(p_app_id text, p_license_key text)
returns text
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_key_b64 text;
begin
  select key_b64 into v_key_b64
    from public.qpair_licenses
   where app_id = p_app_id
     and license_key_hash = encode(digest(p_license_key, 'sha256'), 'hex')
     and not revoked
     and (expires_at is null or expires_at > now());
  if v_key_b64 is null then
    raise exception 'invalid license' using errcode = '28000';
  end if;
  return v_key_b64;
end;
$$;

revoke all on function public.qpair_get_key(text, text) from public, anon, authenticated;

-- Example registration (values printed by the packer):
-- insert into public.qpair_licenses (app_id, license_key_hash, key_b64, max_devices)
-- values (
--   'com.example.app',
--   encode(digest('QPAIR-....license....', 'sha256'), 'hex'),
--   '<server share key_b64 from packer>',
--   3
-- );
--
-- Revoke a license:  update public.qpair_licenses set revoked = true where id = '...';
-- Free a device slot: delete from public.qpair_activations where id = '...';
