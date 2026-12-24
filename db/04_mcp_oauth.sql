-- Login do conector no padrão OAuth 2.1 (schema mcp_auth). Idempotente e NUNCA apaga nada.
-- Código de autorização e tokens só existem aqui como hash SHA-256 (nunca em texto puro).
-- Só a role atend_auth entra; as outras roles não enxergam este schema.

-- Aplicativos registrados (registro dinâmico, RFC 7591). O segredo, se houver, só como hash.
create table if not exists mcp_auth.oauth_clientes (
    client_id    text primary key,
    segredo_hash text,
    dados        jsonb not null,
    criado_em    timestamptz not null default now()
);

-- Pedidos de login em andamento: o que o aplicativo pediu em /authorize, esperando a tela de
-- senha + código. O identificador do pedido e o token CSRF só ficam como hash.
create table if not exists mcp_auth.oauth_pedidos (
    pedido_hash  text primary key,
    client_id    text not null references mcp_auth.oauth_clientes (client_id),
    dados        jsonb not null,
    csrf_hash    text,
    tentativas   integer not null default 0,
    criado_em    timestamptz not null default now(),
    expira_em    timestamptz not null,
    usado_em     timestamptz
);

-- Códigos de autorização: uso único, vida curta. "familia" já nasce aqui para que, se o mesmo
-- código for apresentado duas vezes, os tokens que ele gerou sejam todos revogados.
create table if not exists mcp_auth.oauth_codigos (
    codigo_hash      text primary key,
    client_id        text not null references mcp_auth.oauth_clientes (client_id),
    usuario_id       bigint not null references mcp_auth.usuarios (id),
    familia          uuid not null,
    escopos          text[] not null,
    code_challenge   text not null,
    redirect_uri     text not null,
    resource         text not null,
    criado_em        timestamptz not null default now(),
    expira_em        timestamptz not null,
    usado_em         timestamptz
);

-- Tokens de acesso (1 h) e de renovação (30 dias, rotativos). Todos de uma mesma entrada
-- (um login) formam uma "família": reuso de um token de renovação já usado revoga a família.
create table if not exists mcp_auth.oauth_tokens (
    id           bigint generated always as identity primary key,
    familia      uuid not null,
    tipo         text not null,
    token_hash   text not null,
    client_id    text not null references mcp_auth.oauth_clientes (client_id),
    usuario_id   bigint not null references mcp_auth.usuarios (id),
    escopos      text[] not null,
    resource     text not null,
    criado_em    timestamptz not null default now(),
    expira_em    timestamptz not null,
    usado_em     timestamptz,
    revogado_em  timestamptz,
    constraint oauth_tokens_tipo_valido check (tipo in ('acesso', 'refresh'))
);

create unique index if not exists oauth_tokens_hash_unico on mcp_auth.oauth_tokens (token_hash);
create index if not exists oauth_tokens_familia on mcp_auth.oauth_tokens (familia);

create index if not exists oauth_tokens_usuario on mcp_auth.oauth_tokens (usuario_id);
-- Passo "Confirmar": depois da senha e do código certos o pedido guarda quem entrou, e só então a
-- pessoa vê o que o aplicativo vai poder ver e autoriza (ou nega).
alter table mcp_auth.oauth_pedidos
    add column if not exists usuario_id bigint references mcp_auth.usuarios (id);
alter table mcp_auth.oauth_pedidos add column if not exists autenticado_em timestamptz;

create index if not exists oauth_pedidos_expira on mcp_auth.oauth_pedidos (expira_em);
create index if not exists oauth_codigos_client on mcp_auth.oauth_codigos (client_id, expira_em);

comment on table mcp_auth.oauth_tokens is
    'Tokens do login OAuth. Só o hash; refresh usado de novo revoga a família inteira.';

revoke all on all tables in schema mcp_auth from public;

-- Sem DELETE: nada é apagado, só marcado como usado ou revogado.
revoke all on mcp_auth.oauth_clientes, mcp_auth.oauth_pedidos, mcp_auth.oauth_codigos,
    mcp_auth.oauth_tokens from atend_auth;
grant select, insert, update on mcp_auth.oauth_clientes to atend_auth;
grant select, insert, update on mcp_auth.oauth_pedidos to atend_auth;
grant select, insert, update on mcp_auth.oauth_codigos to atend_auth;
grant select, insert, update on mcp_auth.oauth_tokens to atend_auth;
