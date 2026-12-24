from __future__ import annotations

import os
from collections.abc import Callable, Iterator, Mapping
from typing import NoReturn

import psycopg
import pytest
from argon2 import PasswordHasher

from apoio_login import ligar_whatsapp, semear
from mcp_atendimento import usuarios
from mcp_atendimento.banco import BancoIndisponivelError, _conectar_admin, criar_bancos
from mcp_atendimento.config import Config, ConfigError, ambiente, carregar

# Partes da suíte podem rodar ao mesmo tempo, cada uma com o seu banco (MCP_TESTE_PARTE=1..8).
_PARTE = os.environ.get("MCP_TESTE_PARTE", "")
BANCO_TESTE = f"mcp_atendimento_teste_{_PARTE}" if _PARTE else "mcp_atendimento_teste"
# Vale mais que o .env: os testes nunca usam o banco, a empresa ou a chave de quem desenvolve.
os.environ.update(
    MCP_DB_NOME=BANCO_TESTE,
    MCP_SISTEMA="empresa-ficticia",
    MCP_LIGACAO_FICTICIA="1",
    MCP_CHAVE_LIGACAO="ZmljdGljaWEtZmljdGljaWEtZmljdGljaWEtMTIzNDU=",
    MCP_CHAVE_CONTATOS="Y29udGF0b3MtZmljdGljaW9zLWNvbnRhdG9zLTEyMzQ=",
)

# A cifra de senha é lenta de propósito e usa vários núcleos. Nos testes ela fica leve; a força de
# verdade é conferida em test_usuarios.py, com a classe original guardada aqui.
HASHER_DE_VERDADE = usuarios.PasswordHasher
usuarios.PasswordHasher = lambda: PasswordHasher(  # type: ignore[assignment, misc]
    time_cost=1, memory_cost=1024, parallelism=1
)

Conectar = Callable[[str], psycopg.Connection[tuple[object, ...]]]

VARIAVEL_PULAR = "MCP_PULAR_BANCO"
MARCA_PULO = "[MCP_PULAR_BANCO]"
SENHAS_OBRIGATORIAS = (
    "MCP_REGISTRO_SENHA",
    "MCP_AUTH_SENHA",
    "MCP_RELATORIO_SENHA",
    "MCP_CONFIG_SENHA",
    "MCP_CONVERSAS_SENHA",
    "MCP_NUMEROS_SENHA",
)
FIXTURES_DE_BANCO = frozenset({"config", "banco_teste", "admin", "registro"})


def _pular_autorizado(env: Mapping[str, str] | None = None) -> bool:
    return (ambiente() if env is None else env).get(VARIAVEL_PULAR) == "1"


def _mensagem(problema: str) -> str:
    return (
        f"Os testes que usam o banco não podem rodar: {problema}\n"
        "Como resolver: siga os passos 1 a 3 do README (instalar, criar o .env com as "
        "senhas e criar o banco) e rode os testes de novo.\n"
        f"Se você quer mesmo rodar sem banco, use {VARIAVEL_PULAR}=1: esses testes serão "
        "pulados e o total de pulados aparece no fim."
    )


def _senhas_faltando(env: Mapping[str, str]) -> list[str]:
    return [nome for nome in SENHAS_OBRIGATORIAS if not env.get(nome)]


def _falhar_ou_pular(problema: str) -> NoReturn:
    if _pular_autorizado():
        pytest.skip(f"{MARCA_PULO} {problema}")
    pytest.fail(_mensagem(problema), pytrace=False)


def pytest_collection_finish(session: pytest.Session) -> None:
    """Se algum teste precisa do banco e faltam as senhas, para a sessão logo no começo."""
    if not any(FIXTURES_DE_BANCO & set(item.fixturenames) for item in session.items):
        return
    faltando = _senhas_faltando(ambiente())
    if faltando and not _pular_autorizado():
        pytest.exit(
            _mensagem(f"falta preencher {', '.join(faltando)} no .env (ou no ambiente)."),
            returncode=1,
        )


def pytest_terminal_summary(terminalreporter: pytest.TerminalReporter) -> None:
    pulados = [
        relatorio
        for relatorio in terminalreporter.stats.get("skipped", [])
        if MARCA_PULO in str(getattr(relatorio, "longrepr", ""))
    ]
    if pulados:
        terminalreporter.section("AVISO: testes de banco pulados", sep="!", yellow=True)
        terminalreporter.write_line(
            f"{len(pulados)} teste(s) foram pulados porque {VARIAVEL_PULAR}=1. "
            "Eles NÃO provam nada sobre o banco. Rode sem essa variável antes de entregar."
        )


@pytest.fixture(scope="session")
def config() -> Config:
    env = {**ambiente(), "MCP_DB_NOME": BANCO_TESTE}
    faltando = _senhas_faltando(env)
    if faltando:
        _falhar_ou_pular(f"falta preencher {', '.join(faltando)} no .env (ou no ambiente).")
    try:
        return carregar(env)
    except ConfigError as erro:
        _falhar_ou_pular(f"a configuração está incorreta ({erro}).")


@pytest.fixture(scope="session")
def banco_teste(config: Config) -> str:
    """Refaz o banco de teste (só ele) uma vez por rodada de testes."""
    try:
        criar_bancos(ambiente(), (BANCO_TESTE,), avisar=lambda _: None)
    except BancoIndisponivelError as erro:
        _falhar_ou_pular(f"o Postgres local não respondeu ({erro}).")
    except ConfigError as erro:
        _falhar_ou_pular(f"a configuração do banco está incorreta ({erro}).")
    # A contagem do limite de perguntas fica no banco: começa zerada a cada rodada de testes.
    with _conectar_admin(ambiente(), BANCO_TESTE) as conn:
        # Só nos bancos de teste: não espera o disco a cada gravação. Os resultados são os mesmos.
        conn.execute(f"alter database {BANCO_TESTE} set synchronous_commit = off")  # type: ignore[arg-type]
        conn.execute(
            "truncate mcp_log.limite_perguntas, mcp_config.ligacao, mcp_config.regras, "
            "mcp_config.atendimento, mcp_conversas.contatos, mcp_conversas.mensagens"
        )
    ligar_whatsapp(config)
    semear(config)
    return BANCO_TESTE


@pytest.fixture
def admin(banco_teste: str) -> Iterator[psycopg.Connection[tuple[object, ...]]]:
    with _conectar_admin(ambiente(), banco_teste) as conn:
        yield conn


@pytest.fixture
def registro(banco_teste: str, config: Config) -> Iterator[psycopg.Connection[tuple[object, ...]]]:
    with psycopg.connect(
        host="localhost",
        port=config.pg_port,
        dbname=banco_teste,
        user=config.registro_usuario,
        password=config.registro_senha,
        connect_timeout=5,
    ) as conn:
        yield conn
