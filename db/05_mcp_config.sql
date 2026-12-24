-- Schema mcp_config: o que o dono configura no painel. Idempotente e nunca apaga nada.
create schema if not exists mcp_config;

-- Uma ligação por empresa. A credencial entra cifrada (Fernet, chave MCP_CHAVE_LIGACAO, fora do
-- banco); desligar apaga a credencial e mantém a linha. `versao` muda a cada troca.
-- `numero_hash` separa as conversas de um número das de outro, se a empresa trocar.
create table if not exists mcp_config.ligacao (
    sistema             text primary key,
    tipo                text not null,
    numero_hash         text not null,
    credencial_cifrada  text,
    versao              integer not null default 1,
    ligado_por          bigint,
    ligado_em           timestamptz not null default now(),
    constraint ligacao_tipo_formato check (tipo ~ '^[a-z][a-z0-9_]{0,30}$'),
    constraint ligacao_numero_formato check (numero_hash ~ '^[0-9a-f]{64}$')
);

-- Prazo de guarda e horário de atendimento. dias: 0 = segunda ... 6 = domingo.
create table if not exists mcp_config.atendimento (
    sistema         text primary key,
    dias_de_guarda  integer not null default 90,
    dias            integer[] not null default '{}',
    abre            time,
    fecha           time,
    atualizado_por  bigint,
    atualizado_em   timestamptz not null default now(),
    constraint atendimento_guarda_valida check (dias_de_guarda between 1 and 365),
    constraint atendimento_dias_validos check (dias <@ array[0, 1, 2, 3, 4, 5, 6]),
    constraint atendimento_horario_valido check (
        (cardinality(dias) = 0 and abre is null and fecha is null)
        or (cardinality(dias) > 0 and abre is not null and fecha is not null and abre < fecha)
    )
);

-- Regra retirada deixa de valer (ativa = false), mas fica para o histórico.
create table if not exists mcp_config.regras (
    id              bigint generated always as identity primary key,
    sistema         text not null,
    titulo          text not null,
    texto           text not null,
    ativa           boolean not null default true,
    atualizada_por  bigint,
    atualizada_em   timestamptz not null default now(),
    constraint regras_titulo_tamanho check (char_length(titulo) between 1 and 120),
    constraint regras_texto_tamanho check (char_length(texto) between 1 and 2000)
);
create index if not exists regras_sistema on mcp_config.regras (sistema) where ativa;

revoke all on schema mcp_config from public;
revoke all on all tables in schema mcp_config from public, atend_config;
grant usage on schema mcp_config to atend_config;
grant select, insert, update on all tables in schema mcp_config to atend_config;
