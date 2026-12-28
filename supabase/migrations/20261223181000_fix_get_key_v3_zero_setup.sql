--
-- Created by Qwanwin
--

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
