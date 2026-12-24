"""Endereços de verificação: /saude (está vivo?) e /pronto (pode atender?).

São abertos, sem login, para o monitoramento. Por isso nunca mostram dado, nome de usuário,
endereço do banco nem a mensagem de erro de verdade. O WhatsApp fora do ar não
derruba o /pronto.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from contextlib import closing
from dataclasses import dataclass

import anyio.to_thread
import psycopg
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from mcp_atendimento.config import Config

SEGUNDOS_MEMORIA = 5.0
SEGUNDOS_ESPERA_BANCO = 3
MOTIVO_BANCO = "O banco de dados não está respondendo."

_CABECALHOS = {"Cache-Control": "no-store"}
_logger = logging.getLogger("mcp_atendimento.saude")


@dataclass(frozen=True)
class Verificacao:
    pronto: bool
    motivo: str = ""


def _banco_responde(config: Config) -> None:
    host = "localhost" if config.pg_host.startswith("/") else config.pg_host
    for usuario, senha in (
        (config.registro_usuario, config.registro_senha),
        (config.config_usuario, config.config_senha),
        (config.conversas_usuario, config.conversas_senha),
        (config.numeros_usuario, config.numeros_senha),
    ):
        with closing(
            psycopg.connect(
                host=host,
                port=config.pg_port,
                dbname=config.pg_database,
                user=usuario,
                password=senha,
                connect_timeout=SEGUNDOS_ESPERA_BANCO,
                application_name="mcp-atendimento-pronto",
            )
        ) as conn:
            conn.read_only = True
            conn.execute("select 1").fetchone()
            conn.rollback()


class Saude:
    def __init__(
        self,
        config: Config,
        *,
        verificar_banco: Callable[[Config], None] = _banco_responde,
        relogio: Callable[[], float] = time.monotonic,
    ) -> None:
        self._config = config
        self._verificar_banco = verificar_banco
        self._relogio = relogio
        self._trava = threading.Lock()
        self._ultima: tuple[float, Verificacao] | None = None

    def _conferir(self) -> Verificacao:
        try:
            self._verificar_banco(self._config)
        except Exception as erro:
            _logger.warning("O banco não respondeu à verificação (%s).", type(erro).__name__)
            return Verificacao(False, MOTIVO_BANCO)
        return Verificacao(True)

    def verificar(self) -> Verificacao:
        """Guardado por poucos segundos: quem chama sem parar não sobrecarrega o banco."""
        with self._trava:
            agora = self._relogio()
            if self._ultima is not None and agora - self._ultima[0] < SEGUNDOS_MEMORIA:
                return self._ultima[1]
            resultado = self._conferir()
            self._ultima = (self._relogio(), resultado)
            return resultado

    async def rota_saude(self, request: Request) -> Response:
        return JSONResponse({"status": "ok"}, headers=_CABECALHOS)

    async def rota_pronto(self, request: Request) -> Response:
        resultado = await anyio.to_thread.run_sync(self.verificar)
        if resultado.pronto:
            return JSONResponse({"status": "pronto"}, headers=_CABECALHOS)
        return JSONResponse(
            {"status": "indisponivel", "motivo": resultado.motivo},
            status_code=503,
            headers=_CABECALHOS,
        )
