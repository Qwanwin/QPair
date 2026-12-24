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
