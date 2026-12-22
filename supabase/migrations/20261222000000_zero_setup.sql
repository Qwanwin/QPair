-- Zero-setup build registration and device activation. Only the Edge
-- Functions call these RPCs with the Supabase service-role key.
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
