"""Cria (ou atualiza) os bancos do conector no Postgres local. Nunca apaga nada."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from pathlib import Path

import psycopg
from psycopg import sql

from mcp_atendimento.config import RAIZ_PROJETO, Config, ConfigError, carregar

BANCOS_PERMITIDOS = ("mcp_atendimento", "mcp_atendimento_teste")
# Os testes podem rodar em partes ao mesmo tempo, cada parte com o seu banco.
BANCOS_DE_PARTES = tuple(f"mcp_atendimento_teste_{n}" for n in range(1, 9))
PASTA_SQL = RAIZ_PROJETO / "db"
# As roles valem para o Postgres inteiro. O prefixo próprio evita trocar a senha das roles de
# outro conector (o mcp-dados usa mcp_*) no mesmo servidor.
ROLES = (
    "atend_registro",
    "atend_auth",
    "atend_relatorio",
    "atend_config",
    "atend_conversas",
    "atend_numeros",
)


class BancoIndisponivelError(Exception):
    """O Postgres local não respondeu ou o ambiente não está seguro para continuar."""


def _conectar_admin(env: Mapping[str, str], banco: str) -> psycopg.Connection[tuple[object, ...]]:
    host = env.get("PGHOST", "")
    if not host.startswith("/"):
        raise BancoIndisponivelError(
            "PGHOST precisa apontar para a pasta do socket do Postgres (começa com /). "
            "O administrador nunca entra pela rede."
        )
    try:
        return psycopg.connect(
            host=host, user=env.get("PGUSER", "postgres"), dbname=banco, connect_timeout=5
        )
    except psycopg.OperationalError as erro:
        raise BancoIndisponivelError(
            "O Postgres local não respondeu pelo socket. Confira se ele está ligado. "
            "Nada foi criado."
        ) from erro


def _arquivos_sql() -> list[Path]:
    arquivos = sorted(PASTA_SQL.glob("*.sql"))
    if not arquivos:
        raise BancoIndisponivelError(f"Nenhum arquivo .sql em {PASTA_SQL}.")
    return arquivos


def _senhas(config: Config) -> dict[str, str]:
    usuarios = (
        config.registro_usuario,
        config.auth_usuario,
        config.relatorio_usuario,
        config.config_usuario,
        config.conversas_usuario,
        config.numeros_usuario,
    )
    if usuarios != ROLES:
        raise ConfigError(f"Os usuários precisam ser {', '.join(ROLES)} (nomes usados em db/).")
    senhas = {
        "MCP_REGISTRO_SENHA": config.registro_senha,
        "MCP_AUTH_SENHA": config.auth_senha,
        "MCP_RELATORIO_SENHA": config.relatorio_senha,
        "MCP_CONFIG_SENHA": config.config_senha,
        "MCP_CONVERSAS_SENHA": config.conversas_senha,
        "MCP_NUMEROS_SENHA": config.numeros_senha,
    }
    for nome, senha in senhas.items():
        if len(senha) < 12:
            raise ConfigError(f"{nome} precisa ter pelo menos 12 caracteres.")
    if len(set(senhas.values())) != len(senhas):
        raise ConfigError("As senhas das roles precisam ser diferentes entre si.")
    return dict(zip(ROLES, senhas.values(), strict=True))


def criar_bancos(
    env: Mapping[str, str],
    bancos: tuple[str, ...] = BANCOS_PERMITIDOS,
    avisar: Callable[[str], None] = print,
) -> None:
    """Roles, bancos, tabelas e permissões. Pode rodar de novo."""
    for banco in bancos:
        if banco not in BANCOS_PERMITIDOS + BANCOS_DE_PARTES:
            raise ConfigError(f"Banco não permitido. Só {', '.join(BANCOS_PERMITIDOS)}.")
    senhas = _senhas(carregar(env))
    roles, *resto = _arquivos_sql()
    with _conectar_admin(env, "postgres") as conn:
        # Uma preparação de cada vez: as roles valem para o Postgres inteiro.
        conn.execute("select pg_advisory_xact_lock(hashtextextended('mcp-atendimento:roles', 0))")
        conn.execute(roles.read_text(encoding="utf-8"))
        for role, senha in senhas.items():
            # O hash é calculado aqui, então a senha em texto puro nunca vai para o servidor.
            cifrada = conn.pgconn.encrypt_password(
                senha.encode(), role.encode(), b"scram-sha-256"
            ).decode()
            conn.execute(
                sql.SQL("alter role {} password {}").format(
                    sql.Identifier(role), sql.Literal(cifrada)
                )
            )
    avisar("Roles prontas.")
    for banco in bancos:
        nome = sql.Identifier(banco)
        with _conectar_admin(env, "postgres") as conn:
            conn.autocommit = True
            existe = conn.execute(
                "select 1 from pg_database where datname = %s", (banco,)
            ).fetchone()
            if not existe:
                conn.execute(sql.SQL("create database {}").format(nome))
        with _conectar_admin(env, banco) as conn:
            conn.execute(sql.SQL("revoke all on database {} from public").format(nome))
            conn.execute(
                sql.SQL("grant connect on database {} to {}").format(
                    nome, sql.SQL(", ").join(sql.Identifier(r) for r in ROLES)
                )
            )
            for arquivo in resto:
                conn.execute(arquivo.read_text(encoding="utf-8"))
        avisar(f"Banco {banco}: {'atualizado' if existe else 'criado'}.")
