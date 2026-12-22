-- QPair Supabase key flow v2 (PairIP-style device-bound licensing).
-- Run this in the Supabase SQL Editor. It is idempotent and migrates a v1
-- install in place.
--
-- Flow: the packer registers a license and server share through the
-- service-role-only qpair_register_pack RPC, then gives the license to the
-- user (only its SHA-256 hash is stored). The app POSTs /rest/v1/rpc/qpair_get_key_v2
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
  add column if not exists note text,
  add column if not exists expected_sig_hash text,
  add column if not exists expected_build_hash text;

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
  p_platform text default '',
  p_sig_hash text default '',
  p_build_hash text default ''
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

  p_device_id := coalesce(p_device_id, '');
  p_platform := left(coalesce(p_platform, ''), 64);
  p_sig_hash := lower(left(coalesce(p_sig_hash,''),64));
  p_build_hash := lower(left(coalesce(p_build_hash,''),64));
  if length(coalesce(p_device_id,'')) < 16
     or length(p_device_id) > 128
     or p_device_id !~ '^[A-Za-z0-9._:-]+$'
     or length(coalesce(p_app_id,'')) > 128
     or length(coalesce(p_license_key,'')) > 256
     or p_platform not in ('','android','android-aarch64','android-arm')
     or (p_sig_hash <> '' and p_sig_hash !~ '^[0-9a-f]{64}$')
     or (p_build_hash <> '' and p_build_hash !~ '^[0-9a-f]{64}$') then
    raise exception 'invalid license' using errcode='28000';
  end if;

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

  if (v_license.expected_sig_hash is not null
      and lower(v_license.expected_sig_hash) <> p_sig_hash)
     or (v_license.expected_build_hash is not null
      and lower(v_license.expected_build_hash) <> p_build_hash) then
    insert into public.qpair_attempts (app_id, license_key_hash, success)
    values (p_app_id, v_hash, false);
    raise exception 'invalid license' using errcode = '28000';
  end if;

  -- Device binding (PairIP-style): first sight of a device consumes a slot,
  -- later launches from the same device are free.
  if true then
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

revoke all on function public.qpair_get_key_v2(text, text, text, text, text, text) from public;
grant execute on function public.qpair_get_key_v2(text, text, text, text, text, text)
  to anon, authenticated;

-- v1 removed: it returned the share unwrapped.
drop function if exists public.qpair_get_key(text, text);

-- v3: one-time challenge, daily key_id, signed response, server program, quota/pooling.
create table if not exists public.qpair_challenges (challenge_hash text primary key, app_id text not null, device_hash text not null, used_at timestamptz not null default now());
create table if not exists public.qpair_requests (id bigint generated always as identity primary key, app_id text not null, license_hash text not null, device_hash text not null, requested_at timestamptz not null default now());
create index if not exists qpair_requests_recent on public.qpair_requests (license_hash, device_hash, requested_at desc);
create table if not exists public.qpair_programs (app_id text not null, build_hash text not null, program_b64 text not null, program_hash text not null, key_id text not null default $$$$, updated_at timestamptz not null default now(), primary key (app_id, build_hash));
alter table public.qpair_challenges enable row level security;
alter table public.qpair_requests enable row level security;
alter table public.qpair_programs enable row level security;

-- Only the packer, authenticated with the Supabase service-role token, may
-- create/update license shares and optional server-side VM programs.
create or replace function public.qpair_register_pack(
  p_app_id text,
  p_license_key_hash text,
  p_key_b64 text,
  p_expected_sig_hash text,
  p_expected_build_hash text,
  p_max_devices integer default 5,
  p_program_b64 text default null,
  p_program_hash text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions, auth
as $$
declare
  v_key bytea;
  v_program bytea;
begin
  if auth.role() is distinct from 'service_role' then
    raise exception 'registration forbidden' using errcode = '42501';
  end if;
  if p_app_id is null or length(p_app_id) < 1 or length(p_app_id) > 200
     or p_license_key_hash is null or p_license_key_hash !~ '^[0-9a-f]{64}$'
     or p_expected_build_hash is null or p_expected_build_hash !~ '^[0-9a-f]{64}$'
     or p_expected_sig_hash is null
     or (p_expected_sig_hash <> '' and p_expected_sig_hash !~ '^[0-9a-f]{64}$')
     or p_max_devices is null or p_max_devices < 1 or p_max_devices > 10000 then
    raise exception 'invalid registration' using errcode = '22023';
  end if;
  if p_key_b64 is null then
    raise exception 'invalid registration key' using errcode = '22023';
  end if;
  v_key := decode(p_key_b64, 'base64');
  if octet_length(v_key) <> 32 then
    raise exception 'invalid registration key' using errcode = '22023';
  end if;
  if p_program_b64 is not null then
    if p_program_hash is null or p_program_hash !~ '^[0-9a-f]{64}$' then
      raise exception 'invalid program registration' using errcode = '22023';
    end if;
    v_program := decode(p_program_b64, 'base64');
    if encode(digest(v_program, 'sha256'), 'hex') <> p_program_hash then
      raise exception 'invalid program registration' using errcode = '22023';
    end if;
  elsif p_program_hash is not null then
    raise exception 'invalid program registration' using errcode = '22023';
  end if;

  insert into public.qpair_licenses (
    app_id, license_key_hash, key_b64, max_devices,
    expected_sig_hash, expected_build_hash
  ) values (
    p_app_id, p_license_key_hash, p_key_b64, p_max_devices,
    nullif(p_expected_sig_hash, ''), p_expected_build_hash
  )
  on conflict (app_id, license_key_hash) do update set
    key_b64 = excluded.key_b64,
    max_devices = excluded.max_devices,
    expected_sig_hash = excluded.expected_sig_hash,
    expected_build_hash = excluded.expected_build_hash,
    updated_at = now();

  if p_program_b64 is not null then
    insert into public.qpair_programs (
      app_id, build_hash, program_b64, program_hash
    ) values (
      p_app_id, p_expected_build_hash, p_program_b64, p_program_hash
    )
    on conflict (app_id, build_hash) do update set
      program_b64 = excluded.program_b64,
      program_hash = excluded.program_hash,
      updated_at = now();
  end if;
  return jsonb_build_object('registered', true);
end;
$$;
revoke all on function public.qpair_register_pack(text,text,text,text,text,integer,text,text)
  from public, anon, authenticated;
grant execute on function public.qpair_register_pack(text,text,text,text,text,integer,text,text)
  to service_role;

create or replace function public.qpair_get_key_v3(p_app_id text, p_license_key text, p_device_id text, p_platform text, p_cert_sha256 text, p_build_hash text, p_c text) returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare v_base jsonb; v_derive bytea; v_now timestamptz := now(); v_day_end timestamptz; v_key_id text; v_server bigint; v_expires bigint; v_grace bigint; v_prog record; v_pnonce bytea; v_pwrap bytea; v_phash text := $$$$; v_canon text; v_sig text; v_count int; v_devices int;
begin
  if p_c is null or length(p_c) < 16 then raise exception $$challenge required$$ using errcode = $$22023$$; end if;
  delete from public.qpair_challenges where used_at < v_now - interval $$5 minutes$$;
  insert into public.qpair_challenges (challenge_hash, app_id, device_hash) values (encode(digest(p_c, $$sha256$$), $$hex$$), p_app_id, encode(digest(p_device_id, $$sha256$$), $$hex$$));
  select count(*) into v_count from public.qpair_requests where license_hash = encode(digest(p_license_key, $$sha256$$), $$hex$$) and device_hash = encode(digest(p_device_id, $$sha256$$), $$hex$$) and requested_at > v_now - interval $$1 hour$$;
  if v_count >= 60 then raise exception $$quota exceeded$$ using errcode = $$54000$$; end if;
  select count(distinct device_hash) into v_devices from public.qpair_requests where license_hash = encode(digest(p_license_key, $$sha256$$), $$hex$$) and requested_at > v_now - interval $$1 day$$;
  if v_devices > 10 then raise exception $$pooling suspected$$ using errcode = $$54000$$; end if;
  insert into public.qpair_requests (app_id, license_hash, device_hash) values (p_app_id, encode(digest(p_license_key, $$sha256$$), $$hex$$), encode(digest(p_device_id, $$sha256$$), $$hex$$));
  v_base := public.qpair_get_key_v2(p_app_id, p_license_key, p_device_id, p_platform, p_cert_sha256, p_build_hash);
  v_derive := hmac(convert_to(p_app_id || $$|$$ || p_device_id, $$UTF8$$), convert_to(p_license_key, $$UTF8$$), $$sha256$$);
  v_day_end := (date_trunc($$day$$, v_now at time zone $$utc$$) + interval $$1 day$$) at time zone $$utc$$;
  v_key_id := $$qp-$$ || to_char(v_now at time zone $$utc$$, $$YYYYMMDD$$) || $$-v1$$;
  v_server := extract(epoch from v_now)::bigint; v_expires := extract(epoch from v_day_end)::bigint; v_grace := v_expires + 172800;
  select * into v_prog from public.qpair_programs where app_id = p_app_id and build_hash = p_build_hash and (key_id = $$$$ or key_id = v_key_id) order by updated_at desc limit 1;
  if found then
    v_phash := v_prog.program_hash; v_pnonce := gen_random_bytes(16); v_pwrap := decode(v_prog.program_b64, $$base64$$);
    for i in 0..(octet_length(v_pwrap)-1) loop v_pwrap := set_byte(v_pwrap, i, get_byte(v_pwrap,i) # get_byte(hmac(v_pnonce || decode(lpad(to_hex(i/32),8,$$0$$),$$hex$$), v_derive, $$sha256$$), i % 32)); end loop;
  end if;
  v_canon := p_c || $$|$$ || v_key_id || $$|$$ || v_server || $$|$$ || v_expires || $$|$$ || v_grace || $$|$$ || v_phash || $$|$$ || (v_base->>$$wrapped_key_b64$$);
  v_sig := encode(hmac(convert_to(v_canon, $$UTF8$$), v_derive, $$sha256$$), $$base64$$);
  return v_base || jsonb_build_object($$expires_at$$, v_expires, $$challenge$$, p_c, $$key_id$$, v_key_id, $$server_time$$, v_server, $$grace_until$$, v_grace, $$program_hash$$, v_phash, $$wrapped_program_b64$$, case when v_pwrap is null then $$$$ else encode(v_pwrap, $$base64$$) end, $$program_nonce_b64$$, case when v_pnonce is null then $$$$ else encode(v_pnonce, $$base64$$) end, $$sig_b64$$, v_sig, $$c$$, p_c, $$k$$, v_key_id, $$t$$, v_server, $$e$$, v_expires, $$g$$, v_grace, $$ph$$, v_phash, $$wp$$, case when v_pwrap is null then $$$$ else encode(v_pwrap, $$base64$$) end, $$pn$$, case when v_pnonce is null then $$$$ else encode(v_pnonce, $$base64$$) end, $$s$$, v_sig);
exception when unique_violation then raise exception $$challenge replay$$ using errcode = $$23505$$;
end; $$;
revoke all on function public.qpair_get_key_v3(text,text,text,text,text,text,text) from public;
grant execute on function public.qpair_get_key_v3(text,text,text,text,text,text,text) to anon, authenticated;
