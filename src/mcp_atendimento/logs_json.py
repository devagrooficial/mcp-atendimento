"""Logs do servidor em JSON, uma linha por evento, sem dados pessoais nem SQL.

Só saem: hora, nível, origem e a mensagem do programa. Erros mostram só o nome do tipo do erro
(a mensagem e o traceback podem conter SQL ou valores). Os acessos HTTP mostram só o método, o
caminho (sem a parte depois do "?") e o código da resposta: o endereço de quem chamou não entra.
"""

from __future__ import annotations

import datetime
import json
import logging
import sys
from typing import IO, Any

NIVEIS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")
_ACESSO = "uvicorn.access"


class FormatadorJson(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        evento: dict[str, Any] = {
            "hora": datetime.datetime.fromtimestamp(record.created, datetime.UTC).isoformat(
                timespec="milliseconds"
            ),
            "nivel": record.levelname,
            "origem": record.name,
        }
        if record.name == _ACESSO:
            evento.update(self._acesso(record))
        else:
            evento["mensagem"] = self._mensagem(record)
        if record.exc_info and record.exc_info[0] is not None:
            evento["erro"] = record.exc_info[0].__name__
        return json.dumps(evento, ensure_ascii=False)

    @staticmethod
    def _mensagem(record: logging.LogRecord) -> str:
        try:
            return record.getMessage()
        except (TypeError, ValueError):
            return str(record.msg)

    @staticmethod
    def _acesso(record: logging.LogRecord) -> dict[str, Any]:
        args = record.args
        if isinstance(args, tuple) and len(args) == 5:
            _, metodo, caminho, _, codigo = args
            return {
                "mensagem": "acesso",
                "metodo": str(metodo),
                "caminho": str(caminho).split("?", 1)[0],
                "codigo": codigo if isinstance(codigo, int) else str(codigo),
            }
        return {"mensagem": "acesso"}


def configurar_logs(nivel: str = "INFO", saida: IO[str] | None = None) -> logging.Handler:
    """Troca os handlers do log raiz por um só, que escreve JSON (por padrão no stderr)."""
    if nivel not in NIVEIS:
        nivel = "INFO"
    handler = logging.StreamHandler(saida if saida is not None else sys.stderr)
    handler.setFormatter(FormatadorJson())
    raiz = logging.getLogger()
    for antigo in list(raiz.handlers):
        raiz.removeHandler(antigo)
    raiz.addHandler(handler)
    # DEBUG vale só para o nosso código: no DEBUG das bibliotecas aparece a resposta inteira.
    raiz.setLevel("INFO" if nivel == "DEBUG" else nivel)
    logging.getLogger("mcp_atendimento").setLevel(nivel)
    return handler
