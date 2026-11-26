-- Macacada Games: conta de ADMINISTRADOR (admin).
-- Rode DEPOIS do supabase-login.sql. Cole no Supabase > SQL Editor > New query > Run.
-- Pode rodar mais de uma vez sem problema.

alter table public.contas add column if not exists admin boolean not null default false;

-- Quem é administrador (só o servidor decide, a criança não consegue se passar por administrador)
create or replace function public.eh_admin(p_token text)
returns boolean language sql security definer set search_path = public stable as $$
  select exists (
    select 1 from public.sessoes s join public.contas c on c.id = s.conta_id
     where s.token = p_token and c.admin
  );
$$;

-- Entrar agora também diz se a conta é de administrador
create or replace function public.entrar(p_apelido text, p_senha text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare
  v_conta public.contas%rowtype;
  v_token text;
begin
  select * into v_conta from public.contas where apelido_lower = lower(btrim(coalesce(p_apelido, '')));
  if not found then
    return jsonb_build_object('erro', 'login_invalido');
  end if;
  if v_conta.bloqueado_ate is not null and v_conta.bloqueado_ate > now() then
    return jsonb_build_object('erro', 'conta_bloqueada');
  end if;
  if v_conta.senha_hash = extensions.crypt(coalesce(p_senha, ''), v_conta.senha_hash) then
    update public.contas set falhas = 0, bloqueado_ate = null, ultimo_acesso = now() where id = v_conta.id;
    v_token := replace(gen_random_uuid()::text, '-', '') || replace(gen_random_uuid()::text, '-', '');
    insert into public.sessoes (token, conta_id) values (v_token, v_conta.id);
    return jsonb_build_object('token', v_token, 'apelido', v_conta.apelido, 'unidade', v_conta.unidade, 'dados', v_conta.dados, 'admin', v_conta.admin);
  end if;
  update public.contas
     set falhas = case when falhas + 1 >= 8 then 0 else falhas + 1 end,
         bloqueado_ate = case when falhas + 1 >= 8 then now() + interval '10 minutes' else bloqueado_ate end
   where id = v_conta.id;
  return jsonb_build_object('erro', 'login_invalido');
end; $$;

-- Lista de todas as contas
create or replace function public.admin_listar(p_token text)
returns jsonb language plpgsql security definer set search_path = public as $$
begin
  if not public.eh_admin(p_token) then
    return jsonb_build_object('erro', 'sem_permissao');
  end if;
  return jsonb_build_object(
    'total', (select count(*) from public.contas),
    'contas', coalesce((
      select jsonb_agg(jsonb_build_object(
        'apelido', c.apelido,
        'unidade', c.unidade,
        'criado', c.criado_em,
        'acesso', c.ultimo_acesso,
        'admin', c.admin,
        'bananas', coalesce(nullif(regexp_replace(coalesce(c.dados -> 'carteira' ->> 'total', ''), '[^0-9]', '', 'g'), '')::bigint, 0),
        'jogos', (select count(*) from public.pontuacoes p where p.conta_id = c.id)
      ) order by c.criado_em desc)
      from public.contas c
    ), '[]'::jsonb)
  );
end; $$;

-- Nova senha para quem esqueceu
create or replace function public.admin_nova_senha(p_token text, p_apelido text, p_senha text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare
  v_id bigint;
begin
  if not public.eh_admin(p_token) then
    return jsonb_build_object('erro', 'sem_permissao');
  end if;
  if char_length(coalesce(p_senha, '')) < 4 or char_length(p_senha) > 30 then
    return jsonb_build_object('erro', 'senha_invalida');
  end if;
  select id into v_id from public.contas where apelido_lower = lower(btrim(coalesce(p_apelido, '')));
  if v_id is null then
    return jsonb_build_object('erro', 'nao_encontrada');
  end if;
  update public.contas
     set senha_hash = extensions.crypt(p_senha, extensions.gen_salt('bf')), falhas = 0, bloqueado_ate = null
   where id = v_id;
  delete from public.sessoes where conta_id = v_id and token <> p_token;
  return jsonb_build_object('ok', true);
end; $$;

-- Apagar uma conta (e as pontuações dela)
create or replace function public.admin_apagar_conta(p_token text, p_apelido text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare
  v_id bigint;
  v_eu bigint;
begin
  if not public.eh_admin(p_token) then
    return jsonb_build_object('erro', 'sem_permissao');
  end if;
  select conta_id into v_eu from public.sessoes where token = p_token;
  select id into v_id from public.contas where apelido_lower = lower(btrim(coalesce(p_apelido, '')));
  if v_id is null then
    return jsonb_build_object('erro', 'nao_encontrada');
  end if;
  if v_id = v_eu then
    return jsonb_build_object('erro', 'propria_conta');
  end if;
  delete from public.contas where id = v_id;
  return jsonb_build_object('ok', true);
end; $$;

-- Apagar as pontuações de uma conta (de um jogo ou de todos)
create or replace function public.admin_zerar_conta(p_token text, p_apelido text, p_jogo text default 'todos')
returns jsonb language plpgsql security definer set search_path = public as $$
declare
  v_id bigint;
begin
  if not public.eh_admin(p_token) then
    return jsonb_build_object('erro', 'sem_permissao');
  end if;
  select id into v_id from public.contas where apelido_lower = lower(btrim(coalesce(p_apelido, '')));
  if v_id is null then
    return jsonb_build_object('erro', 'nao_encontrada');
  end if;
  if p_jogo = 'todos' then
    delete from public.pontuacoes where conta_id = v_id;
  else
    delete from public.pontuacoes where conta_id = v_id and jogo = p_jogo;
  end if;
  return jsonb_build_object('ok', true);
end; $$;

-- Zerar o ranking de um jogo (ou de todos)
create or replace function public.admin_zerar_ranking(p_token text, p_jogo text)
returns jsonb language plpgsql security definer set search_path = public as $$
begin
  if not public.eh_admin(p_token) then
    return jsonb_build_object('erro', 'sem_permissao');
  end if;
  if p_jogo = 'todos' then
    delete from public.pontuacoes;
  else
    delete from public.pontuacoes where jogo = p_jogo;
  end if;
  return jsonb_build_object('ok', true);
end; $$;

-- Trocar o código de entrada (não usado na versão pública)
create or replace function public.admin_trocar_codigo(p_token text, p_codigo text)
returns jsonb language plpgsql security definer set search_path = public as $$
begin
  if not public.eh_admin(p_token) then
    return jsonb_build_object('erro', 'sem_permissao');
  end if;
  if char_length(btrim(coalesce(p_codigo, ''))) < 4 or char_length(btrim(p_codigo)) > 20 then
    return jsonb_build_object('erro', 'codigo_invalido');
  end if;
  update public.config_clube set codigo = upper(btrim(p_codigo)) where id = 1;
  return jsonb_build_object('ok', true);
end; $$;

-- Dar ou tirar o acesso de administrador de outra pessoa
create or replace function public.admin_definir_diretor(p_token text, p_apelido text, p_admin boolean)
returns jsonb language plpgsql security definer set search_path = public as $$
declare
  v_id bigint;
  v_eu bigint;
begin
  if not public.eh_admin(p_token) then
    return jsonb_build_object('erro', 'sem_permissao');
  end if;
  select conta_id into v_eu from public.sessoes where token = p_token;
  select id into v_id from public.contas where apelido_lower = lower(btrim(coalesce(p_apelido, '')));
  if v_id is null then
    return jsonb_build_object('erro', 'nao_encontrada');
  end if;
  if v_id = v_eu then
    return jsonb_build_object('erro', 'propria_conta');
  end if;
  update public.contas set admin = coalesce(p_admin, false) where id = v_id;
  return jsonb_build_object('ok', true);
end; $$;

revoke all on function public.eh_admin(text) from public;
revoke all on function public.entrar(text, text) from public;
revoke all on function public.admin_listar(text) from public;
revoke all on function public.admin_nova_senha(text, text, text) from public;
revoke all on function public.admin_apagar_conta(text, text) from public;
revoke all on function public.admin_zerar_conta(text, text, text) from public;
revoke all on function public.admin_zerar_ranking(text, text) from public;
revoke all on function public.admin_trocar_codigo(text, text) from public;
revoke all on function public.admin_definir_diretor(text, text, boolean) from public;
grant execute on function public.entrar(text, text) to anon, authenticated;
grant execute on function public.admin_listar(text) to anon, authenticated;
grant execute on function public.admin_nova_senha(text, text, text) to anon, authenticated;
grant execute on function public.admin_apagar_conta(text, text) to anon, authenticated;
grant execute on function public.admin_zerar_conta(text, text, text) to anon, authenticated;
grant execute on function public.admin_zerar_ranking(text, text) to anon, authenticated;
grant execute on function public.admin_trocar_codigo(text, text) to anon, authenticated;
grant execute on function public.admin_definir_diretor(text, text, boolean) to anon, authenticated;

-- ===== AGORA, TORNE A SUA CONTA ADMINISTRADORA =====
-- 1) Crie a sua conta normal no app (por exemplo, com o apelido Jonas).
-- 2) Troque 'jonas' abaixo pelo SEU apelido, em minúsculas, e rode só esta linha:
update public.contas set admin = true where apelido_lower = 'jonas';
-- 3) No app, saia da conta e entre de novo. Aparece o Painel do Administrador em Meu macaco.
