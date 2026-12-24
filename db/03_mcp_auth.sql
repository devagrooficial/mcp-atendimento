-- Schema mcp_auth: quem pode usar o conector. Separado dos dados do sistema e do log.
-- Idempotente e NUNCA apaga nada: rodar de novo mantém as pessoas já cadastradas.
-- Só a role atend_auth entra aqui; as outras roles não enxergam este schema.
create schema if not exists mcp_auth;

create table if not exists mcp_auth.usuarios (
    id          bigint generated always as identity primary key,
    email       text not null,
    nome        text not null,
    papel       text not null,
    sistema     text not null,
    senha_hash  text not null,
    ativo       boolean not null default true,
    criado_em   timestamptz not null default now(),
    constraint usuarios_papel_valido check (papel in ('dono', 'leitor', 'operacao', 'gestor')),
    constraint usuarios_email_formato check (email = lower(email) and position('@' in email) > 1),
    constraint usuarios_nome_preenchido check (btrim(nome) <> ''),
    constraint usuarios_sistema_preenchido check (btrim(sistema) <> '')
);

-- Bancos que já tinham a tabela ganham os novos papéis (só troca a regra; nenhuma pessoa é mexida).
alter table mcp_auth.usuarios drop constraint if exists usuarios_papel_valido;
alter table mcp_auth.usuarios add constraint usuarios_papel_valido
    check (papel in ('dono', 'leitor', 'operacao', 'gestor'));

create unique index if not exists usuarios_email_unico on mcp_auth.usuarios (email);

comment on table mcp_auth.usuarios is 'Pessoas que podem usar o conector. Senha só como hash argon2id.';

-- Segundo fator (TOTP, RFC 6238). O segredo NUNCA fica em texto puro: só o token Fernet
-- (cifrado com a chave MCP_CHAVE_TOTP, que mora fora do banco). Colunas novas entram com
-- "if not exists" para valer também em bancos que já tinham a tabela.
alter table mcp_auth.usuarios add column if not exists totp_segredo_cifrado text;
alter table mcp_auth.usuarios add column if not exists totp_ativo boolean not null default false;
alter table mcp_auth.usuarios add column if not exists totp_ultimo_passo bigint;

do $$
begin
    if not exists (
        select 1 from pg_constraint
        where conrelid = 'mcp_auth.usuarios'::regclass and conname = 'usuarios_totp_ativo_tem_segredo'
    ) then
        alter table mcp_auth.usuarios add constraint usuarios_totp_ativo_tem_segredo
            check (not totp_ativo or totp_segredo_cifrado is not null);
    end if;
end
$$;

-- Códigos de recuperação: 8 por pessoa, uso único, só o hash (argon2id) fica guardado.
create table if not exists mcp_auth.codigos_recuperacao (
    id           bigint generated always as identity primary key,
    usuario_id   bigint not null references mcp_auth.usuarios (id),
    codigo_hash  text not null,
    criado_em    timestamptz not null default now(),
    usado_em     timestamptz,
    revogado_em  timestamptz
);

create index if not exists codigos_recuperacao_usuario on mcp_auth.codigos_recuperacao (usuario_id);

comment on table mcp_auth.codigos_recuperacao is
    'Códigos de recuperação do 2FA. Só o hash; usado ou revogado nunca volta a valer.';

-- Links de uso único que o dono entrega à pessoa: primeiro acesso (criar senha e ligar o 2FA),
-- nova senha e novo código do celular. Só o hash do link fica guardado; vale 30 minutos.
create table if not exists mcp_auth.links (
    id           bigint generated always as identity primary key,
    usuario_id   bigint not null references mcp_auth.usuarios (id),
    tipo         text not null,
    token_hash   text not null,
    etapa        text not null default 'inicio',
    tentativas   integer not null default 0,
    criado_por   bigint,
    criado_em    timestamptz not null default now(),
    expira_em    timestamptz not null,
    usado_em     timestamptz,
    revogado_em  timestamptz,
    constraint links_tipo_valido check (tipo in ('primeiro_acesso', 'senha', 'totp')),
    constraint links_etapa_valida check (etapa in ('inicio', 'totp')),
    constraint links_hash_formato check (token_hash ~ '^[0-9a-f]{64}$')
);

-- Segredo do navegador que passou pela etapa 1 (só o hash): sem ele, a etapa do QR code não abre.
alter table mcp_auth.links add column if not exists passe_hash text;

create unique index if not exists links_token_unico on mcp_auth.links (token_hash);
create index if not exists links_usuario on mcp_auth.links (usuario_id);

comment on table mcp_auth.links is
    'Links de primeiro acesso, nova senha e novo 2FA. Só o hash; usado, vencido ou revogado não vale.';

revoke all on schema mcp_auth from public;
revoke all on all tables in schema mcp_auth from public;

-- Sem DELETE: pessoa que sai é desativada, e o histórico fica.
-- Só as tabelas deste arquivo: refazer o 05 não pode tirar as permissões do 06 (login OAuth).
revoke all on mcp_auth.usuarios, mcp_auth.codigos_recuperacao, mcp_auth.links from atend_auth;
grant usage on schema mcp_auth to atend_auth;
grant select, insert, update on mcp_auth.usuarios to atend_auth;
grant select, insert, update on mcp_auth.codigos_recuperacao to atend_auth;
grant select, insert, update on mcp_auth.links to atend_auth;
