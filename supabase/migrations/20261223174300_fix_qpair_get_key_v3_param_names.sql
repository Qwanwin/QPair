--
-- Created by Qwanwin
--

do $do$ declare v_def text; begin select pg_get_functiondef(p.oid) into v_def from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname='public' and p.proname='qpair_get_key_v3'; if v_def is null then raise exception 'qpair_get_key_v3 not found'; end if; v_def := replace(replace(v_def,'p_cert_sha256','p_sig_hash'),'p_challenge','p_c'); execute 'drop function public.qpair_get_key_v3(text,text,text,text,text,text,text)'; execute v_def; execute 'revoke all on function public.qpair_get_key_v3(text,text,text,text,text,text,text) from public'; execute 'grant execute on function public.qpair_get_key_v3(text,text,text,text,text,text,text) to anon, authenticated, service_role'; end $do$;
notify pgrst, 'reload schema';
