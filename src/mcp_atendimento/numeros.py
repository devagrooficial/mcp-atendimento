"""Lê do banco só datas e lados, para as contas. A role `atend_numeros` não vê nome nem telefone."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import psycopg

from mcp_atendimento.config import Config, ConfigError

MAX_LINHAS = 200_000
SQL_ALCANCE = (
    "select min(m.quando) filter (where m.lado in ('cliente', 'empresa')), "
    "max(m.quando) filter (where m.lado = 'cliente'), "
    "max(m.quando) filter (where m.lado = 'empresa'), "
    "count(*) filter (where m.lado = 'indefinido') "
    "from mcp_conversas.contatos c join mcp_conversas.mensagens m on m.contato_id = c.id "
    "where c.sistema = %s and c.numero_hash = %s and m.quando > %s"
)


class GrandeDemaisError(Exception):
    pass


@dataclass(frozen=True)
class Espera:
    """Do primeiro recado sem resposta até a resposta. None = ainda sem resposta."""

    contato: int
    desde: datetime
    respondida: datetime | None
    mensagens: int


@dataclass(frozen=True)
class Movimento:
    contato: int
    quando: datetime
    do_cliente: bool


@dataclass(frozen=True)
class Alcance:
    primeira: datetime | None
    ultima_recebida: datetime | None
    ultima_resposta: datetime | None
    sem_classificar: int = 0


class Numeros:
    def __init__(self, config: Config) -> None:
        if not config.numeros_senha:
            raise ConfigError("Falta a variável de ambiente MCP_NUMEROS_SENHA.")
        self._config = config
        self._host = "localhost" if config.pg_host.startswith("/") else config.pg_host

    def _ler(self, consulta: str, valores: Sequence[object]) -> list[tuple[Any, ...]]:
        texto: Any = consulta
        with psycopg.connect(
            host=self._host,
            port=self._config.pg_port,
            dbname=self._config.pg_database,
            user=self._config.numeros_usuario,
            password=self._config.numeros_senha,
            connect_timeout=5,
            application_name="mcp-atendimento-numeros",
        ) as conn:
            conn.read_only = True
            linhas = conn.execute(texto, (self._config.sistema, *valores)).fetchall()
        if len(linhas) > MAX_LINHAS:
            raise GrandeDemaisError
        return linhas

    def alcance(self, numero: str, corte: datetime) -> Alcance:
        (linha,) = self._ler(SQL_ALCANCE, (numero, corte))
        return Alcance(*linha)

    def movimento(
        self, numero: str, corte: datetime, de: datetime, antes_de: datetime
    ) -> tuple[Movimento, ...]:
        linhas = self._ler(
            "select m.contato_id, m.quando, m.lado = 'cliente' "
            "from mcp_conversas.contatos c join mcp_conversas.mensagens m on m.contato_id = c.id "
            "where c.sistema = %s and c.numero_hash = %s and m.quando > %s and m.quando >= %s "
            "and m.quando < %s and m.lado in ('cliente', 'empresa') limit %s",
            (numero, corte, de, antes_de, MAX_LINHAS + 1),
        )
        return tuple(Movimento(*linha) for linha in linhas)

    def esperas(
        self,
        numero: str,
        corte: datetime,
        de: datetime,
        antes_de: datetime,
        so_abertas: bool = False,
    ) -> tuple[Espera, ...]:
        """Esperas que começaram no período. No mesmo segundo, o cliente vem antes da empresa."""
        linhas = self._ler(
            "with m as (select m.contato_id, m.quando, m.lado, "
            "count(*) filter (where m.lado = 'empresa') over (partition by m.contato_id "
            "order by m.quando desc, m.lado desc) as bloco "
            "from mcp_conversas.contatos c join mcp_conversas.mensagens m on m.contato_id = c.id "
            "where c.sistema = %s and c.numero_hash = %s and m.quando > %s "
            "and m.lado in ('cliente', 'empresa')) "
            "select contato_id, min(quando) filter (where lado = 'cliente'), "
            "min(quando) filter (where lado = 'empresa'), count(*) filter (where lado = 'cliente') "
            "from m where not %s or bloco = 0 group by contato_id, bloco "
            "having min(quando) filter (where lado = 'cliente') >= %s "
            "and min(quando) filter (where lado = 'cliente') < %s "
            "limit %s",
            (numero, corte, so_abertas, de, antes_de, MAX_LINHAS + 1),
        )
        return tuple(Espera(*linha) for linha in linhas)
