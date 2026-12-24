-- Schema mcp_log: registro de toda pergunta (aceita ou recusada). Só a role atend_registro grava.
-- Nunca é apagado por este script, para não perder histórico.
create schema if not exists mcp_log;

create table if not exists mcp_log.consultas (
    id          bigint generated always as identity primary key,
    usuario     text not null,
    sistema     text not null,
    quando      timestamptz not null default now(),
    -- Só a ferramenta e o período. Nunca valores, o que a pessoa digitou ou dado de cliente.
    ferramenta  text not null,
    periodo     text not null default '',
    linhas      integer,
    recusada    boolean not null,
    motivo      text,
    duracao_ms  integer
);

comment on table mcp_log.consultas is 'Registro de cada pergunta feita ao conector, aceita ou recusada.';

-- Marca a consulta respondida pelo cache (sem ler o banco de novo). Idempotente.
alter table mcp_log.consultas add column if not exists cache boolean not null default false;

-- Eventos de segurança do login (falha, bloqueio, entrada). Guarda só o necessário para os
-- freios de tentativa valerem mesmo se o conector reiniciar: NUNCA senha, código ou e-mail em
-- texto (só um hash do e-mail digitado). Nunca é apagado por este script.
create table if not exists mcp_log.seguranca (
    id             bigint generated always as identity primary key,
    quando         timestamptz not null default now(),
    tipo           text not null,
    canal          text not null,
    chave_usuario  text,
    usuario_id     bigint,
    origem         text,
    fator          text,
    motivo         text,
    bloqueado_ate  timestamptz,
    constraint seguranca_tipo_valido check (
        tipo in ('falha_login', 'login_ok', 'bloqueio', 'tentativa_bloqueada', 'ataque_barrado',
            'config_alterada', 'pessoa_criada', 'pessoa_alterada', 'senha_trocada')
    ),
    constraint seguranca_canal_valido check (canal in ('oauth', 'painel', 'mcp', 'conta', 'webhook')),
    constraint seguranca_fator_valido check (fator is null or fator in ('senha', 'segundo_fator')),
    constraint seguranca_motivo_valido check (motivo is null or motivo in ('usuario', 'origem'))
);

create index if not exists seguranca_usuario_quando on mcp_log.seguranca (chave_usuario, quando)
    where chave_usuario is not null;
create index if not exists seguranca_origem_quando on mcp_log.seguranca (origem, quando)
    where origem is not null;
create index if not exists seguranca_tipo_quando on mcp_log.seguranca (tipo, quando);

-- Ataques barrados (pedido recusado de OAuth, Bearer inválido, Host estranho, reuso de código...).
-- `ataque` é só um nome curto (endpoint:motivo), nunca o conteúdo do pedido. Idempotente: as
-- regras são refeitas para valerem também em bancos criados antes desta coluna.
alter table mcp_log.seguranca add column if not exists ataque text;
alter table mcp_log.seguranca drop constraint if exists seguranca_tipo_valido;
alter table mcp_log.seguranca add constraint seguranca_tipo_valido check (
    tipo in ('falha_login', 'login_ok', 'bloqueio', 'tentativa_bloqueada', 'ataque_barrado',
            'config_alterada', 'pessoa_criada', 'pessoa_alterada', 'senha_trocada')
);
alter table mcp_log.seguranca drop constraint if exists seguranca_canal_valido;
alter table mcp_log.seguranca add constraint seguranca_canal_valido check (
    canal in ('oauth', 'painel', 'mcp', 'conta', 'webhook')
);
alter table mcp_log.seguranca drop constraint if exists seguranca_ataque_valido;
alter table mcp_log.seguranca add constraint seguranca_ataque_valido check (
    ataque is null or ataque ~ '^[a-z0-9_:.-]{1,80}$'
);

comment on table mcp_log.seguranca is
    'Falhas, bloqueios e entradas do login. Sem senha, sem código e sem e-mail em texto.';

-- Contador do limite de perguntas (por minuto e por dia). Fica no banco para valer depois de
-- reiniciar o conector. `chave` é um hash de sistema + pessoa: nenhum e-mail em texto. As linhas
-- velhas (mais de 24 horas) são apagadas pelo próprio conector.
create table if not exists mcp_log.limite_perguntas (
    chave   text not null,
    quando  timestamptz not null default now(),
    constraint limite_chave_valida check (chave ~ '^[0-9a-f]{64}$')
);

create index if not exists limite_chave_quando on mcp_log.limite_perguntas (chave, quando);
create index if not exists limite_quando on mcp_log.limite_perguntas (quando);

comment on table mcp_log.limite_perguntas is
    'Uma linha por pergunta aceita, só para contar o limite. Sem e-mail.';
