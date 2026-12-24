"""Limite de perguntas por pessoa: por minuto e, se configurado, por dia.

A conta é feita por par (sistema, usuário): quem exagera só trava a si mesmo, nunca os outros,
e o mesmo e-mail em dois sistemas tem duas contas separadas.

Regras:
- chamada barrada não conta (esperar é suficiente, insistir não aumenta a espera);
- o "dia" é uma janela móvel de 24 horas, para a mensagem poder dizer quanto falta;
- `LimitesNoBanco` (o que o conector usa) guarda a contagem em `mcp_log.limite_perguntas`:
  reiniciar o conector não zera, e duas cópias do conector contam juntas. A pessoa entra só
  como um hash (sistema + usuário), sem e-mail em texto;
- `Limites` conta na memória do programa (reiniciar zera). Fica para os testes e para quem
  monta o executor passando o próprio contador.
"""

from __future__ import annotations

import hashlib
import math
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol, cast

import psycopg

from mcp_atendimento.config import Config

JANELA_MINUTO = 60.0
JANELA_DIA = 24 * 60 * 60.0


@dataclass(frozen=True)
class Decisao:
    """Se barrou, `motivo` é "minuto" ou "dia" e `espere_segundos` é quanto falta."""

    permitido: bool
    motivo: str = ""
    espere_segundos: int = 0


def texto_espera(segundos: int) -> str:
    """Tempo de espera em palavras simples (arredonda para cima)."""
    segundos = max(1, segundos)
    if segundos < 60:
        return f"{segundos} segundo{'s' if segundos != 1 else ''}"
    minutos = math.ceil(segundos / 60)
    if minutos < 60:
        return f"{minutos} minuto{'s' if minutos != 1 else ''}"
    horas, resto = divmod(minutos, 60)
    horas_txt = f"{horas} hora{'s' if horas != 1 else ''}"
    if resto == 0:
        return horas_txt
    return f"{horas_txt} e {resto} minuto{'s' if resto != 1 else ''}"


def _falta(fila: deque[float], maximo: int, janela: float, agora: float) -> int:
    """Segundos até a fila voltar a ter espaço (0 se já tem)."""
    if len(fila) < maximo:
        return 0
    # O banco arredonda a hora em microssegundos: ela pode voltar um fio depois de `agora`.
    falta = min(janela, fila[len(fila) - maximo] + janela - agora)
    return max(1, math.ceil(falta))


class Limites:
    def __init__(
        self,
        por_minuto: int,
        por_dia: int | None = None,
        relogio: Callable[[], float] = time.monotonic,
    ) -> None:
        if por_minuto <= 0 or (por_dia is not None and por_dia <= 0):
            raise ValueError("Os limites precisam ser maiores que zero.")
        self._por_minuto = por_minuto
        self._por_dia = por_dia
        self._relogio = relogio
        self._minuto: dict[tuple[str, str], deque[float]] = {}
        self._dia: dict[tuple[str, str], deque[float]] = {}
        self._trava = threading.Lock()

    @property
    def por_minuto(self) -> int:
        return self._por_minuto

    @property
    def por_dia(self) -> int | None:
        return self._por_dia

    def verificar(self, sistema: str, usuario: str) -> Decisao:
        """Confere e, se liberar, já conta a chamada. Qualquer erro aqui deve virar recusa."""
        chave = (sistema, usuario)
        agora = self._relogio()
        with self._trava:
            minuto = self._minuto.setdefault(chave, deque())
            while minuto and agora - minuto[0] >= JANELA_MINUTO:
                minuto.popleft()
            dia: deque[float] | None = None
            if self._por_dia is not None:
                dia = self._dia.setdefault(chave, deque())
                while dia and agora - dia[0] >= JANELA_DIA:
                    dia.popleft()

            espera_minuto = _falta(minuto, self._por_minuto, JANELA_MINUTO, agora)
            espera_dia = 0
            if dia is not None and self._por_dia is not None:
                espera_dia = _falta(dia, self._por_dia, JANELA_DIA, agora)
            if espera_minuto or espera_dia:
                # Se os dois estouraram, só adianta voltar quando o mais demorado passar.
                if espera_dia >= espera_minuto:
                    return Decisao(False, "dia", espera_dia)
                return Decisao(False, "minuto", espera_minuto)

            minuto.append(agora)
            if dia is not None:
                dia.append(agora)
            return Decisao(True)


class Contador(Protocol):
    """O que o executor precisa de um contador de limite."""

    def verificar(self, sistema: str, usuario: str) -> Decisao: ...


LIMPEZA_A_CADA = 600.0


class LimitesNoBanco:
    """Mesma regra de `Limites`, com a contagem no banco (role do registro)."""

    def __init__(self, config: Config, relogio: Callable[[], float] = time.time) -> None:
        if config.limite_por_minuto <= 0 or (
            config.limite_por_dia is not None and config.limite_por_dia <= 0
        ):
            raise ValueError("Os limites precisam ser maiores que zero.")
        self._config = config
        self._por_minuto = config.limite_por_minuto
        self._por_dia = config.limite_por_dia
        self._relogio = relogio
        self._janela = JANELA_DIA if self._por_dia is not None else JANELA_MINUTO
        self._host = "localhost" if config.pg_host.startswith("/") else config.pg_host
        self._ultima_limpeza: float | None = None

    @property
    def por_minuto(self) -> int:
        return self._por_minuto

    @property
    def por_dia(self) -> int | None:
        return self._por_dia

    @staticmethod
    def chave(sistema: str, usuario: str) -> str:
        return hashlib.sha256(f"{sistema}\n{usuario}".encode()).hexdigest()

    def verificar(self, sistema: str, usuario: str) -> Decisao:
        """Confere e, se liberar, já conta a chamada. Erro do banco sobe: quem chama recusa."""
        chave = self.chave(sistema, usuario)
        agora = self._relogio()
        with psycopg.connect(
            host=self._host,
            port=self._config.pg_port,
            dbname=self._config.pg_database,
            user=self._config.registro_usuario,
            password=self._config.registro_senha,
            connect_timeout=5,
            application_name="mcp-atendimento-limite",
        ) as conn:
            # Uma pessoa de cada vez: dois pedidos juntos não passam os dois do limite.
            conn.execute("select pg_advisory_xact_lock(hashtextextended(%s, 0))", (chave,))
            conn.execute(
                "delete from mcp_log.limite_perguntas where chave = %s "
                "and quando <= to_timestamp(%s)",
                (chave, agora - self._janela),
            )
            if self._ultima_limpeza is None or abs(agora - self._ultima_limpeza) >= LIMPEZA_A_CADA:
                self._ultima_limpeza = agora
                conn.execute(
                    "delete from mcp_log.limite_perguntas where quando <= to_timestamp(%s)",
                    (agora - JANELA_DIA,),
                )
            linhas = conn.execute(
                "select extract(epoch from quando) from mcp_log.limite_perguntas "
                "where chave = %s and quando <= to_timestamp(%s) order by quando",
                (chave, agora),
            ).fetchall()
            momentos = [float(cast(float, linha[0])) for linha in linhas]
            minuto = deque(m for m in momentos if agora - m < JANELA_MINUTO)
            espera_minuto = _falta(minuto, self._por_minuto, JANELA_MINUTO, agora)
            espera_dia = 0
            if self._por_dia is not None:
                espera_dia = _falta(deque(momentos), self._por_dia, JANELA_DIA, agora)
            if espera_minuto or espera_dia:
                if espera_dia >= espera_minuto:
                    return Decisao(False, "dia", espera_dia)
                return Decisao(False, "minuto", espera_minuto)
            conn.execute(
                "insert into mcp_log.limite_perguntas (chave, quando) "
                "values (%s, to_timestamp(%s))",
                (chave, agora),
            )
        return Decisao(True)
