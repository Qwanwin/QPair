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
