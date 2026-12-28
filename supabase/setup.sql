--
-- Created by Qwanwin
--
-- QPair self-host database setup. Run this whole file once in the
-- Supabase SQL editor of a fresh project. It is generated from
-- schema.sql plus the zero-setup migrations, in dependency order,
-- with the corrected get-key response signature. Safe to re-run.

--
-- Created by Qwanwin
--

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
  end if;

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


drop function if exists public.qpair_get_key(text, text);


create table if not exists public.qpair_challenges (challenge_hash text primary key, app_id text not null, device_hash text not null, used_at timestamptz not null default now());
create table if not exists public.qpair_requests (id bigint generated always as identity primary key, app_id text not null, license_hash text not null, device_hash text not null, requested_at timestamptz not null default now());
create index if not exists qpair_requests_recent on public.qpair_requests (license_hash, device_hash, requested_at desc);
create table if not exists public.qpair_programs (app_id text not null, build_hash text not null, program_b64 text not null, program_hash text not null, key_id text not null default $$$$, updated_at timestamptz not null default now(), primary key (app_id, build_hash));
alter table public.qpair_challenges enable row level security;
alter table public.qpair_requests enable row level security;
alter table public.qpair_programs enable row level security;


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

create or replace function public.qpair_get_key_v3(p_app_id text, p_license_key text, p_device_id text, p_platform text, p_sig_hash text, p_build_hash text, p_c text) returns jsonb language plpgsql security definer set search_path = public, extensions as $qpair$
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
  v_base := public.qpair_get_key_v2(p_app_id, p_license_key, p_device_id, p_platform, p_sig_hash, p_build_hash);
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
end; $qpair$;
revoke all on function public.qpair_get_key_v3(text,text,text,text,text,text,text) from public;
grant execute on function public.qpair_get_key_v3(text,text,text,text,text,text,text) to anon, authenticated;

--
-- Created by Qwanwin
--

create table if not exists public.qpair_builds (
  build_id text primary key,
  app_id text not null,
  package_name text not null,
  cert_sha256 text not null,
  build_hash text not null,
  key_b64 text not null,
  program_b64 text,
  program_hash text,
  max_devices integer not null default 5,
  revoked boolean not null default false,
  registered_ip_hash text not null,
  created_at timestamptz not null default now(),
  constraint qpair_build_id_uuid check (build_id ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'),
  constraint qpair_package_name check (package_name ~ '^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$'),
  constraint qpair_build_cert_hash check (cert_sha256 ~ '^[0-9a-f]{64}$'),
  constraint qpair_build_fingerprint check (build_hash ~ '^[0-9a-f]{64}$'),
  constraint qpair_build_device_cap check (max_devices between 1 and 5)
);

create table if not exists public.qpair_auto_activations (
  build_id text not null references public.qpair_builds(build_id) on delete cascade,
  device_id_hash text not null,
  device_key_hash text not null,
  license_id uuid references public.qpair_licenses(id) on delete set null,
  first_seen_at timestamptz not null default now(),
  last_seen_at timestamptz not null default now(),
  revoked boolean not null default false,
  primary key (build_id, device_id_hash)
);

create table if not exists public.qpair_zero_setup_nonces (
  nonce_hash text primary key,
  action text not null check (action in ('register', 'activate')),
  created_at timestamptz not null default now()
);

create table if not exists public.qpair_zero_setup_audit (
  id bigint generated always as identity primary key,
  action text not null,
  build_id text,
  app_id text,
  package_name text,
  cert_sha256 text,
  build_hash text,
  device_id_hash text,
  ip_hash text not null,
  outcome text not null,
  detail_code text not null,
  created_at timestamptz not null default now()
);

create index if not exists qpair_builds_package_recent
  on public.qpair_builds(package_name, cert_sha256, created_at desc);
create index if not exists qpair_builds_ip_recent
  on public.qpair_builds(registered_ip_hash, created_at desc);
create index if not exists qpair_auto_activations_build
  on public.qpair_auto_activations(build_id, last_seen_at desc);
create index if not exists qpair_zero_setup_audit_recent
  on public.qpair_zero_setup_audit(created_at desc);

alter table public.qpair_builds enable row level security;
alter table public.qpair_auto_activations enable row level security;
alter table public.qpair_zero_setup_nonces enable row level security;
alter table public.qpair_zero_setup_audit enable row level security;
revoke all on public.qpair_builds, public.qpair_auto_activations,
  public.qpair_zero_setup_nonces, public.qpair_zero_setup_audit
  from public, anon, authenticated;

create or replace function public.qpair_register_build(
  p_build_id text,
  p_app_id text,
  p_package_name text,
  p_cert_sha256 text,
  p_build_hash text,
  p_key_b64 text,
  p_program_b64 text,
  p_program_hash text,
  p_ip_hash text,
  p_nonce_hash text,
  p_timestamp bigint
) returns jsonb
language plpgsql security definer
set search_path = public, extensions, auth
as $$
declare
  v_existing public.qpair_builds%rowtype;
  v_program bytea;
  v_key bytea;
begin
  if auth.role() is distinct from 'service_role' then
    raise exception 'forbidden' using errcode = '42501';
  end if;
  perform pg_advisory_xact_lock(hashtext(coalesce(p_build_id, '')));
  perform pg_advisory_xact_lock(hashtext('qpair-register-ip:' || coalesce(p_ip_hash, '')));
  perform pg_advisory_xact_lock(hashtext('qpair-register-package:'
    || coalesce(p_package_name, '') || '|' || coalesce(p_cert_sha256, '')));
  if p_build_id !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
     or p_app_id is null or length(p_app_id) not between 1 and 200
     or p_package_name !~ '^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$'
     or length(p_package_name) > 200
     or p_cert_sha256 !~ '^[0-9a-f]{64}$'
     or p_build_hash !~ '^[0-9a-f]{64}$'
     or p_ip_hash !~ '^[0-9a-f]{64}$'
     or p_nonce_hash !~ '^[0-9a-f]{64}$'
     or abs(extract(epoch from now())::bigint - p_timestamp) > 300 then
    raise exception 'invalid registration' using errcode = '22023';
  end if;
  v_key := decode(p_key_b64, 'base64');
  if octet_length(v_key) <> 32 then
    raise exception 'invalid registration' using errcode = '22023';
  end if;
  if p_program_b64 is not null then
    v_program := decode(p_program_b64, 'base64');
    if octet_length(v_program) > 2097152
       or p_program_hash !~ '^[0-9a-f]{64}$'
       or encode(digest(v_program, 'sha256'), 'hex') <> p_program_hash then
      raise exception 'invalid registration' using errcode = '22023';
    end if;
  elsif p_program_hash is not null then
    raise exception 'invalid registration' using errcode = '22023';
  end if;

  select * into v_existing from public.qpair_builds where build_id = p_build_id;
  if found then
    if v_existing.app_id = p_app_id and v_existing.package_name = p_package_name
       and v_existing.cert_sha256 = p_cert_sha256 and v_existing.build_hash = p_build_hash
       and v_existing.key_b64 = p_key_b64
       and v_existing.program_b64 is not distinct from p_program_b64
       and v_existing.program_hash is not distinct from p_program_hash then
      return jsonb_build_object('registered', true, 'idempotent', true);
    end if;
    raise exception 'registration conflict' using errcode = '23505';
  end if;

  insert into public.qpair_zero_setup_nonces(nonce_hash, action)
    values (p_nonce_hash, 'register');
  if (select count(*) from public.qpair_builds
      where registered_ip_hash = p_ip_hash and created_at > now() - interval '1 day') >= 20
     or (select count(*) from public.qpair_builds
      where package_name = p_package_name and cert_sha256 = p_cert_sha256
        and created_at > now() - interval '1 day') >= 50
     or (select count(*) from public.qpair_builds) >= 100000 then
    insert into public.qpair_zero_setup_audit(action, build_id, app_id,
      package_name, cert_sha256, build_hash, ip_hash, outcome, detail_code)
      values ('register', p_build_id, p_app_id, p_package_name, p_cert_sha256,
        p_build_hash, p_ip_hash, 'rejected', 'quota');
    raise exception 'registration quota' using errcode = '54000';
  end if;

  insert into public.qpair_builds(build_id, app_id, package_name, cert_sha256,
    build_hash, key_b64, program_b64, program_hash, registered_ip_hash)
    values (p_build_id, p_app_id, p_package_name, p_cert_sha256, p_build_hash,
      p_key_b64, p_program_b64, p_program_hash, p_ip_hash);
  if p_program_b64 is not null then
    insert into public.qpair_programs(app_id, build_hash, program_b64, program_hash)
      values (p_app_id, p_build_hash, p_program_b64, p_program_hash)
      on conflict (app_id, build_hash) do update set
        program_b64 = excluded.program_b64,
        program_hash = excluded.program_hash,
        updated_at = now();
  end if;
  insert into public.qpair_zero_setup_audit(action, build_id, app_id,
    package_name, cert_sha256, build_hash, ip_hash, outcome, detail_code)
    values ('register', p_build_id, p_app_id, p_package_name, p_cert_sha256,
      p_build_hash, p_ip_hash, 'success', 'registered');
  delete from public.qpair_zero_setup_nonces
    where created_at < now() - interval '1 day';
  delete from public.qpair_zero_setup_audit
    where created_at < now() - interval '90 days';
  return jsonb_build_object('registered', true, 'idempotent', false);
end;
$$;

create or replace function public.qpair_activate_build(
  p_build_id text,
  p_app_id text,
  p_package_name text,
  p_cert_sha256 text,
  p_build_hash text,
  p_device_id_hash text,
  p_device_key_hash text,
  p_license_hash text,
  p_ip_hash text,
  p_nonce_hash text,
  p_timestamp bigint
) returns jsonb
language plpgsql security definer
set search_path = public, extensions, auth
as $$
declare
  v_build public.qpair_builds%rowtype;
  v_activation public.qpair_auto_activations%rowtype;
  v_license_id uuid;
  v_old_revoked boolean;
begin
  if auth.role() is distinct from 'service_role' then
    raise exception 'forbidden' using errcode = '42501';
  end if;
  if p_build_id !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
     or p_app_id is null or length(p_app_id) not between 1 and 200
     or p_package_name !~ '^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$'
     or p_cert_sha256 !~ '^[0-9a-f]{64}$'
     or p_build_hash !~ '^[0-9a-f]{64}$'
     or p_device_id_hash !~ '^[0-9a-f]{64}$'
     or p_device_key_hash !~ '^[0-9a-f]{64}$'
     or p_license_hash !~ '^[0-9a-f]{64}$'
     or p_ip_hash !~ '^[0-9a-f]{64}$'
     or p_nonce_hash !~ '^[0-9a-f]{64}$'
     or abs(extract(epoch from now())::bigint - p_timestamp) > 300 then
    raise exception 'invalid activation' using errcode = '22023';
  end if;

  select * into v_build from public.qpair_builds
    where build_id = p_build_id for update;
  if not found or v_build.revoked or v_build.app_id <> p_app_id
     or v_build.package_name <> p_package_name
     or v_build.cert_sha256 <> p_cert_sha256
     or v_build.build_hash <> p_build_hash then
    insert into public.qpair_zero_setup_audit(action, build_id, app_id,
      package_name, cert_sha256, build_hash, device_id_hash, ip_hash, outcome, detail_code)
      values ('activate', p_build_id, p_app_id, p_package_name, p_cert_sha256,
        p_build_hash, p_device_id_hash, p_ip_hash, 'rejected', 'binding');
    raise exception 'activation rejected' using errcode = '28000';
  end if;
  perform pg_advisory_xact_lock(hashtext('qpair-activate-ip:' || p_ip_hash));
  perform pg_advisory_xact_lock(hashtext('qpair-activate-device:' || p_device_id_hash));
  insert into public.qpair_zero_setup_nonces(nonce_hash, action)
    values (p_nonce_hash, 'activate');
  if (select count(*) from public.qpair_auto_activations
      where build_id = p_build_id and not revoked) >= v_build.max_devices
     and not exists (select 1 from public.qpair_auto_activations
       where build_id = p_build_id and device_id_hash = p_device_id_hash and not revoked) then
    insert into public.qpair_zero_setup_audit(action, build_id, app_id,
      package_name, cert_sha256, build_hash, device_id_hash, ip_hash, outcome, detail_code)
      values ('activate', p_build_id, p_app_id, p_package_name, p_cert_sha256,
        p_build_hash, p_device_id_hash, p_ip_hash, 'rejected', 'device_cap');
    raise exception 'activation limit' using errcode = '54000';
  end if;
  if (select count(*) from public.qpair_auto_activations
      where last_seen_at > now() - interval '1 hour' and device_id_hash = p_device_id_hash) >= 60
     or (select count(*) from public.qpair_zero_setup_audit
      where ip_hash = p_ip_hash and action = 'activate'
        and created_at > now() - interval '1 hour') >= 100 then
    raise exception 'activation rate limit' using errcode = '54000';
  end if;

  select * into v_activation from public.qpair_auto_activations
    where build_id = p_build_id and device_id_hash = p_device_id_hash for update;
  if found and v_activation.license_id is not null then
    select revoked into v_old_revoked from public.qpair_licenses
      where id = v_activation.license_id;
    if coalesce(v_old_revoked, true) then
      raise exception 'activation revoked' using errcode = '28000';
    end if;
    update public.qpair_licenses set revoked = true where id = v_activation.license_id;
  end if;
  insert into public.qpair_licenses(app_id, license_key_hash, key_b64,
      max_devices, expected_sig_hash, expected_build_hash, expires_at, note)
    values (p_app_id, p_license_hash, v_build.key_b64, 1, p_cert_sha256,
      p_build_hash, now() + interval '7 days', 'automatic build ' || p_build_id)
    returning id into v_license_id;
  insert into public.qpair_auto_activations(build_id, device_id_hash,
      device_key_hash, license_id, last_seen_at, revoked)
    values (p_build_id, p_device_id_hash, p_device_key_hash, v_license_id, now(), false)
    on conflict (build_id, device_id_hash) do update set
      device_key_hash = excluded.device_key_hash,
      license_id = excluded.license_id,
      last_seen_at = now(),
      revoked = false;
  insert into public.qpair_zero_setup_audit(action, build_id, app_id,
      package_name, cert_sha256, build_hash, device_id_hash, ip_hash, outcome, detail_code)
    values ('activate', p_build_id, p_app_id, p_package_name, p_cert_sha256,
      p_build_hash, p_device_id_hash, p_ip_hash, 'success', 'activated');
  delete from public.qpair_zero_setup_nonces
    where created_at < now() - interval '1 day';
  return jsonb_build_object('activated', true);
end;
$$;

create or replace function public.qpair_revoke_build()
returns trigger language plpgsql security definer set search_path = public
as $$
begin
  if new.revoked and not old.revoked then
    update public.qpair_licenses set revoked = true
      where note = 'automatic build ' || new.build_id;
    update public.qpair_auto_activations set revoked = true
      where build_id = new.build_id;
  end if;
  return new;
end;
$$;
drop trigger if exists qpair_build_revoke on public.qpair_builds;
create trigger qpair_build_revoke after update of revoked on public.qpair_builds
  for each row execute function public.qpair_revoke_build();

revoke all on function public.qpair_register_build(text,text,text,text,text,text,text,text,text,text,bigint)
  from public, anon, authenticated;
grant execute on function public.qpair_register_build(text,text,text,text,text,text,text,text,text,text,bigint)
  to service_role;
revoke all on function public.qpair_activate_build(text,text,text,text,text,text,text,text,text,text,bigint)
  from public, anon, authenticated;
grant execute on function public.qpair_activate_build(text,text,text,text,text,text,text,text,text,text,bigint)
  to service_role;

alter table public.qpair_licenses add column if not exists status text not null default 'active';

--
-- Created by Qwanwin
--

alter table public.qpair_licenses add column if not exists note text;

delete from public.qpair_attempts where app_id = 'mark.via.gp';

do $$
declare d text;
begin
  select pg_get_functiondef(oid) into d from pg_proc
   where pronamespace = 'public'::regnamespace and proname = 'qpair_activate_build';
  if d is not null then
    d := replace(d, '>= 60', '>= 600');
    d := replace(d, '>= 100', '>= 1000');
    execute d;
  end if;
end $$;

--
-- Created by Qwanwin
--

alter table public.qpair_licenses
  add column if not exists revoked boolean not null default false;

do $patch$
declare
  v_def text;
begin
  select pg_get_functiondef(p.oid) into v_def
  from pg_proc p
  join pg_namespace ns on ns.oid = p.pronamespace
  where ns.nspname = 'public' and p.proname = 'qpair_activate_build';
  if v_def is null then
    raise exception 'qpair_activate_build not found';
  end if;
  if position('on conflict (app_id, license_key_hash)' in v_def) > 0 then
    return;
  end if;
  if position('returning id into v_license_id;' in v_def) = 0 then
    raise exception 'patch anchor not found in qpair_activate_build';
  end if;
  v_def := replace(v_def, 'returning id into v_license_id;',
    'on conflict (app_id, license_key_hash) do update set key_b64 = excluded.key_b64, max_devices = excluded.max_devices, expected_sig_hash = excluded.expected_sig_hash, expected_build_hash = excluded.expected_build_hash, expires_at = excluded.expires_at, note = excluded.note, status = ''active'', revoked = false returning id into v_license_id;');
  execute v_def;
end
$patch$;

notify pgrst, 'reload schema';
