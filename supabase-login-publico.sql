-- Macacada Games: contas (apelido + senha), ranking e progresso salvo na internet.
-- Cole tudo no Supabase > SQL Editor > New query e clique em Run. Deve aparecer "Success".
-- Pode rodar mais de uma vez sem problema.

create extension if not exists pgcrypto with schema extensions;
grant usage on schema public to anon, authenticated;

-- Tabela antiga do código de entrada. Na versão pública o código NÃO é usado.
create table if not exists public.config_clube (
  id integer primary key default 1 check (id = 1),
  codigo text not null
);
insert into public.config_clube (id, codigo) values (1, 'MACACADA') on conflict (id) do nothing;
alter table public.config_clube enable row level security;

-- Contas das crianças: só apelido, senha (guardada embaralhada) e o progresso do jogo.
create table if not exists public.contas (
  id bigint generated always as identity primary key,
  apelido text not null check (char_length(apelido) between 3 and 10),
  apelido_lower text generated always as (lower(apelido)) stored,
  unidade text,
  senha_hash text not null,
  dados jsonb not null default '{}'::jsonb,
  falhas integer not null default 0,
  bloqueado_ate timestamptz,
  criado_em timestamptz not null default now(),
  ultimo_acesso timestamptz
);
create unique index if not exists contas_apelido_unico on public.contas (apelido_lower);

create table if not exists public.sessoes (
  token text primary key,
  conta_id bigint not null references public.contas(id) on delete cascade,
  criado_em timestamptz not null default now()
);

-- Pontuações: uma linha por conta e por jogo, sempre com a melhor pontuação.
create table if not exists public.pontuacoes (
  id bigint generated always as identity primary key,
  jogo text not null,
  apelido text not null check (char_length(apelido) between 1 and 10),
  pontos integer not null check (pontos between 0 and 1000000),
  criado_em timestamptz not null default now()
);
alter table public.pontuacoes add column if not exists conta_id bigint references public.contas(id) on delete cascade;
alter table public.pontuacoes add column if not exists atualizado_em timestamptz not null default now();
-- limpa linhas de jogos antigos que não existem mais (evita erro ao criar a regra abaixo)
delete from public.pontuacoes where jogo not in ('pulo','kart','chefoes_f1','chefoes_f2','chefoes_boss','chefoes_boss2','chefoes_boss3','chefoes_boss4','corre','selva','deserto','xadrez','fusao','naval','ligue4','pct','memoria','desenha');
alter table public.pontuacoes drop constraint if exists pontuacoes_jogo_check;
alter table public.pontuacoes add constraint pontuacoes_jogo_check
  check (jogo in ('pulo','kart','chefoes_f1','chefoes_f2','chefoes_boss','chefoes_boss2','chefoes_boss3','chefoes_boss4','corre','selva','deserto','xadrez','fusao','naval','ligue4','pct','memoria','desenha'));
create unique index if not exists pontuacoes_conta_jogo on public.pontuacoes (conta_id, jogo);

alter table public.contas enable row level security;
alter table public.sessoes enable row level security;
alter table public.pontuacoes enable row level security;
revoke all on public.contas, public.sessoes, public.pontuacoes from anon, authenticated;

-- Funções antigas, trocadas pelas novas
drop function if exists public.salvar_pontuacao(text, text, integer, text);
drop function if exists public.top_jogo(text);

-- Criar conta
create or replace function public.criar_conta(p_apelido text, p_senha text, p_codigo text, p_unidade text default null)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare
  v_ap text := btrim(coalesce(p_apelido, ''));
  v_id bigint;
  v_token text;
begin
  if v_ap !~ '^[A-Za-zÀ-ÿ0-9_-]{3,10}$' then
    return jsonb_build_object('erro', 'apelido_invalido');
  end if;
  if char_length(coalesce(p_senha, '')) < 4 or char_length(p_senha) > 30 then
    return jsonb_build_object('erro', 'senha_invalida');
  end if;
  if exists (select 1 from public.contas where apelido_lower = lower(v_ap)) then
    return jsonb_build_object('erro', 'apelido_em_uso');
  end if;
  begin
    insert into public.contas (apelido, senha_hash, unidade, ultimo_acesso)
    values (v_ap, extensions.crypt(p_senha, extensions.gen_salt('bf')), left(btrim(coalesce(p_unidade, '')), 20), now())
    returning id into v_id;
  exception when unique_violation then
    return jsonb_build_object('erro', 'apelido_em_uso');
  end;
  v_token := replace(gen_random_uuid()::text, '-', '') || replace(gen_random_uuid()::text, '-', '');
  insert into public.sessoes (token, conta_id) values (v_token, v_id);
  return jsonb_build_object('token', v_token, 'apelido', v_ap);
end; $$;

-- Entrar (depois de 8 senhas erradas, a conta espera 10 minutos)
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
    return jsonb_build_object('token', v_token, 'apelido', v_conta.apelido, 'unidade', v_conta.unidade, 'dados', v_conta.dados);
  end if;
  update public.contas
     set falhas = case when falhas + 1 >= 8 then 0 else falhas + 1 end,
         bloqueado_ate = case when falhas + 1 >= 8 then now() + interval '10 minutes' else bloqueado_ate end
   where id = v_conta.id;
  return jsonb_build_object('erro', 'login_invalido');
end; $$;

-- Sair
create or replace function public.sair(p_token text)
returns jsonb language plpgsql security definer set search_path = public as $$
begin
  delete from public.sessoes where token = p_token;
  return jsonb_build_object('ok', true);
end; $$;

-- Guardar a pontuação (só vale a melhor de cada jogo)
create or replace function public.salvar_pontuacao(p_token text, p_jogo text, p_pontos integer)
returns jsonb language plpgsql security definer set search_path = public as $$
declare
  v_conta bigint;
  v_ap text;
  v_melhor integer;
begin
  select conta_id into v_conta from public.sessoes where token = p_token;
  if v_conta is null then
    return jsonb_build_object('erro', 'sessao_invalida');
  end if;
  if p_jogo not in ('pulo','kart','chefoes_f1','chefoes_f2','chefoes_boss','chefoes_boss2','chefoes_boss3','chefoes_boss4','corre','selva','deserto','xadrez','fusao','naval','ligue4','pct','memoria','desenha') then
    return jsonb_build_object('erro', 'jogo_invalido');
  end if;
  if p_pontos is null or p_pontos < 0 or p_pontos > 1000000 then
    return jsonb_build_object('erro', 'pontos_invalidos');
  end if;
  select apelido into v_ap from public.contas where id = v_conta;
  insert into public.pontuacoes (conta_id, jogo, apelido, pontos)
  values (v_conta, p_jogo, v_ap, p_pontos)
  on conflict (conta_id, jogo) do update
     set pontos = greatest(public.pontuacoes.pontos, excluded.pontos),
         apelido = excluded.apelido,
         atualizado_em = now()
  returning pontos into v_melhor;
  return jsonb_build_object('ok', true, 'melhor', v_melhor);
end; $$;

-- Os 10 melhores de cada jogo
create or replace function public.top_jogo(p_jogo text)
returns table(apelido text, pontos integer, heroi text)
language sql security definer set search_path = public stable as $$
  select p.apelido, max(p.pontos)::integer, max(c.dados -> 'perfil' ->> 'hero')
    from public.pontuacoes p
    left join public.contas c on c.id = p.conta_id
   where p.jogo = p_jogo
   group by p.apelido
   order by 2 desc, 1
   limit 10;
$$;

-- Em que lugar a criança está
create or replace function public.minha_posicao(p_token text, p_jogo text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare
  v_conta bigint;
  v_ap text;
  v_pos integer;
  v_total integer;
begin
  select conta_id into v_conta from public.sessoes where token = p_token;
  if v_conta is null then
    return jsonb_build_object('erro', 'sessao_invalida');
  end if;
  select apelido into v_ap from public.contas where id = v_conta;
  with m as (
    select apelido, max(pontos) as pts from public.pontuacoes where jogo = p_jogo group by apelido
  ), r as (
    select apelido, rank() over (order by pts desc) as lugar from m
  )
  select r.lugar, (select count(*) from m) into v_pos, v_total from r where r.apelido = v_ap;
  return jsonb_build_object('pos', v_pos, 'total', v_total);
end; $$;

-- Guardar e buscar o progresso (macaco, bananas, prêmios)
create or replace function public.salvar_progresso(p_token text, p_dados jsonb)
returns jsonb language plpgsql security definer set search_path = public as $$
declare
  v_conta bigint;
begin
  select conta_id into v_conta from public.sessoes where token = p_token;
  if v_conta is null then
    return jsonb_build_object('erro', 'sessao_invalida');
  end if;
  if p_dados is null or length(p_dados::text) > 30000 then
    return jsonb_build_object('erro', 'dados_invalidos');
  end if;
  update public.contas set dados = p_dados, ultimo_acesso = now() where id = v_conta;
  return jsonb_build_object('ok', true);
end; $$;

create or replace function public.carregar_progresso(p_token text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare
  v_conta bigint;
  v_dados jsonb;
begin
  select conta_id into v_conta from public.sessoes where token = p_token;
  if v_conta is null then
    return jsonb_build_object('erro', 'sessao_invalida');
  end if;
  select dados into v_dados from public.contas where id = v_conta;
  return jsonb_build_object('dados', v_dados);
end; $$;

-- Quem pode usar cada função
revoke all on function public.criar_conta(text, text, text, text) from public;
revoke all on function public.entrar(text, text) from public;
revoke all on function public.sair(text) from public;
revoke all on function public.salvar_pontuacao(text, text, integer) from public;
revoke all on function public.top_jogo(text) from public;
revoke all on function public.minha_posicao(text, text) from public;
revoke all on function public.salvar_progresso(text, jsonb) from public;
revoke all on function public.carregar_progresso(text) from public;
grant execute on function public.criar_conta(text, text, text, text) to anon, authenticated;
grant execute on function public.entrar(text, text) to anon, authenticated;
grant execute on function public.sair(text) to anon, authenticated;
grant execute on function public.salvar_pontuacao(text, text, integer) to anon, authenticated;
grant execute on function public.top_jogo(text) to anon, authenticated;
grant execute on function public.minha_posicao(text, text) to anon, authenticated;
grant execute on function public.salvar_progresso(text, jsonb) to anon, authenticated;
grant execute on function public.carregar_progresso(text) to anon, authenticated;

-- ===== Para o administrador (rode só quando precisar, uma linha de cada vez) =====
-- Ver as contas:            select apelido, unidade, criado_em, ultimo_acesso from public.contas order by criado_em desc;
-- Apagar uma conta:         delete from public.contas where apelido_lower = 'ana';
-- Nova senha para a Ana:    update public.contas set senha_hash = extensions.crypt('1234', extensions.gen_salt('bf')), falhas = 0, bloqueado_ate = null where apelido_lower = 'ana';
-- Zerar o ranking de tudo:  delete from public.pontuacoes;
-- Trocar o código de entrada (não usado na versão pública): update public.config_clube set codigo = 'NOVO' where id = 1;
