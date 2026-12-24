-- Schema mcp_conversas: quem escreveu, quando e de que lado. O TEXTO DAS MENSAGENS NÃO É GUARDADO.
-- Identificadores da Meta (que podem conter o telefone) entram só como HMAC. Idempotente.
create schema if not exists mcp_conversas;

create table if not exists mcp_conversas.contatos (
    id                bigint generated always as identity primary key,
    sistema           text not null,
    numero_hash       text not null,
    usuario_hash      text,
    telefone_hash     text,
    nome_cifrado      text,
    telefone_cifrado  text,
    criado_em         timestamptz not null default now(),
    constraint contatos_tem_chave check (usuario_hash is not null or telefone_hash is not null)
);
create unique index if not exists contatos_usuario
    on mcp_conversas.contatos (sistema, numero_hash, usuario_hash) where usuario_hash is not null;
create unique index if not exists contatos_telefone
    on mcp_conversas.contatos (sistema, numero_hash, telefone_hash) where telefone_hash is not null;

-- lado: cliente e empresa contam. indefinido = a empresa enviou algo que a Meta ainda não
-- classificou; outro = campanha ou aviso automático; falhou = não chegou ao cliente.
create table if not exists mcp_conversas.mensagens (
    contato_id  bigint not null references mcp_conversas.contatos (id) on delete cascade,
    id_hash     text not null,
    quando      timestamptz not null,
    lado        text not null,
    primary key (contato_id, id_hash),
    constraint mensagens_lado_valido
        check (lado in ('cliente', 'empresa', 'indefinido', 'outro', 'falhou'))
);
create index if not exists mensagens_quando on mcp_conversas.mensagens (quando);
create index if not exists mensagens_contato on mcp_conversas.mensagens (contato_id, quando);

-- Quem pediu para sair: só o código (HMAC), por poucos dias. Sem isto, um aviso antigo que a Meta
-- mandasse de novo traria a pessoa de volta.
create table if not exists mcp_conversas.apagados (
    sistema     text not null,
    hash        text not null,
    apagado_em  timestamptz not null,
    primary key (sistema, hash)
);

revoke all on schema mcp_conversas from public;
revoke all on all tables in schema mcp_conversas from public, atend_conversas, atend_numeros;
grant usage on schema mcp_conversas to atend_conversas, atend_numeros;
-- Recebe os avisos, mostra a lista ao dono, limpa o que venceu e apaga um contato a pedido.
grant select, insert, update, delete on mcp_conversas.contatos, mcp_conversas.mensagens,
    mcp_conversas.apagados
    to atend_conversas;
-- O que responde ao Claude: não enxerga nome nem telefone, nem cifrados.
grant select (id, sistema, numero_hash) on mcp_conversas.contatos to atend_numeros;
grant select (contato_id, quando, lado) on mcp_conversas.mensagens to atend_numeros;
