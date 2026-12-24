"""Dados do painel do dono: quem está conectado, números do dia, série de 14 dias e consultas.

Regras:
- O log é lido só como `atend_relatorio` (só lê o log). O log tem a ferramenta e o período; o
  resultado das perguntas nem existe nele.
- Os aplicativos conectados vêm do cadastro de logins (`ArmazemOAuth`, role `atend_auth`).
- Só leitura. Tudo em horário de São Paulo.
- O motivo de uma recusa só é mostrado quando foi o conector que recusou (texto nosso, curto).
  Falha na consulta mostra só "Erro ao consultar".
"""

from __future__ import annotations

import csv
import io
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Any, cast

import psycopg

from mcp_atendimento import relatorio_uso
from mcp_atendimento.config import Config, ConfigError
from mcp_atendimento.exportar_log import COLUNAS, FUSO, ExportadorLog, Periodo
from mcp_atendimento.oauth_armazem import AplicativoConectado, ArmazemOAuth
from mcp_atendimento.sistema import ConfigSistema

JANELA_USO_SEGUNDOS = 15 * 60
DIAS_DO_GRAFICO = 14
MAX_CONSULTAS = 50
MAX_MOTIVO = 140
MAX_DIAS_CSV = 366
MAX_LINHAS_CSV = 50_000

_CONTROLE = re.compile(r"[\x00-\x1f\x7f]")


class PainelError(Exception):
    """Pedido inválido do painel, com mensagem que a pessoa pode ler."""


@dataclass(frozen=True)
class Aplicativo:
    client_id: str
    nome: str
    pessoas: tuple[str, ...]
    desde: datetime
    ultimo_uso: datetime | None


@dataclass(frozen=True)
class Estado:
    codigo: str  # "conectado", "parado" ou "nenhum"
    titulo: str
    detalhe: str


@dataclass(frozen=True)
class Numeros:
    perguntas: int
    recusadas: int
    tempo_medio_ms: float | None
    do_cache: int


@dataclass(frozen=True)
class DiaDaSerie:
    dia: date
    perguntas: int


@dataclass(frozen=True)
class Consulta:
    quando: datetime
    pessoa: str
    areas: tuple[str, ...]
    linhas: int | None
    duracao_ms: int | None
    situacao: str  # "ok", "recusada" ou "erro"
    motivo: str
    do_cache: bool


@dataclass(frozen=True)
class Visao:
    estado: Estado
    aplicativos: tuple[Aplicativo, ...]
    numeros: Numeros
    consultas: tuple[Consulta, ...]
    serie: tuple[DiaDaSerie, ...]


def _depois_de(segundos: float) -> str:
    if segundos < 60:
        return "há instantes"
    minutos = int(segundos // 60)
    if minutos < 60:
        return f"há {minutos} min"
    horas = minutos // 60
    if horas < 24:
        return f"há {horas} h"
    dias = horas // 24
    return f"há {dias} dia" if dias == 1 else f"há {dias} dias"


def calcular_estado(aplicativos: list[Aplicativo], agora: datetime) -> Estado:
    """ "Conectado" = login válido e pergunta com sucesso nos últimos 15 minutos."""
    if not aplicativos:
        return Estado(
            "nenhum",
            "Nenhum aplicativo conectado",
            "Ninguém tem permissão para ler os dados agora.",
        )
    usos = [a.ultimo_uso for a in aplicativos if a.ultimo_uso is not None]
    ultimo = max(usos) if usos else None
    segundos = 0.0 if ultimo is None else (agora - ultimo).total_seconds()
    if ultimo is not None and segundos <= JANELA_USO_SEGUNDOS:
        return Estado(
            "conectado",
            "Conectado ✓",
            f"O Claude está lendo os dados. Última pergunta {_depois_de(segundos)}.",
        )
    if ultimo is None:
        return Estado(
            "parado",
            "Conectado, sem uso agora",
            "O aplicativo está conectado, mas ainda não leu nada.",
        )
    return Estado(
        "parado",
        "Conectado, sem uso agora",
        f"Ninguém perguntou nos últimos 15 minutos. Última pergunta {_depois_de(segundos)}.",
    )


def _situacao(recusada: bool, motivo: str | None) -> tuple[str, str]:
    if recusada:
        limpo = _CONTROLE.sub(" ", motivo or "").strip()
        if len(limpo) > MAX_MOTIVO:
            limpo = limpo[: MAX_MOTIVO - 1] + "…"
        return "recusada", limpo or "Recusada pelo conector."
    if motivo:
        return "erro", "Erro ao consultar."
    return "ok", ""


def serie_completa(por_dia: list[dict[str, Any]], hoje: date) -> tuple[DiaDaSerie, ...]:
    """Os últimos 14 dias, com zero nos dias sem pergunta."""
    contagem = {str(item["dia"]): int(item["perguntas"]) for item in por_dia}
    dias = [hoje - timedelta(days=n) for n in range(DIAS_DO_GRAFICO - 1, -1, -1)]
    return tuple(DiaDaSerie(d, contagem.get(d.isoformat(), 0)) for d in dias)


class PainelDados:
    def __init__(
        self,
        config: Config,
        sistema: ConfigSistema,
        armazem: ArmazemOAuth,
        relogio: Callable[[], float] = time.time,
    ) -> None:
        if not config.relatorio_senha:
            raise ConfigError("Falta a variável de ambiente MCP_RELATORIO_SENHA.")
        self._config = config
        self._sistema = sistema
        self._armazem = armazem
        self._relogio = relogio
        # Nunca usa o socket do administrador: entra pela rede local, com senha.
        self._host = "localhost" if config.pg_host.startswith("/") else config.pg_host

    def _agora(self) -> datetime:
        return datetime.fromtimestamp(self._relogio(), tz=UTC)

    def _conectar_log(self) -> psycopg.Connection[tuple[object, ...]]:
        return psycopg.connect(
            host=self._host,
            port=self._config.pg_port,
            dbname=self._config.pg_database,
            user=self._config.relatorio_usuario,
            password=self._config.relatorio_senha,
            connect_timeout=5,
            application_name="mcp-atendimento-painel",
        )

    def _ultimo_uso_por_pessoa(
        self, conn: psycopg.Connection[tuple[object, ...]]
    ) -> dict[str, datetime]:
        linhas = conn.execute(
            "select usuario, max(quando) from mcp_log.consultas "
            "where sistema = %s and not recusada and motivo is null and quando >= %s "
            "group by usuario",
            (self._config.sistema, self._agora() - timedelta(days=30)),
        ).fetchall()
        return {str(usuario): cast(datetime, quando) for usuario, quando in linhas}

    def aplicativos(self) -> list[Aplicativo]:
        conectados: list[AplicativoConectado] = self._armazem.aplicativos_conectados(
            self._config.sistema
        )
        if not conectados:
            return []
        with self._conectar_log() as conn:
            usos = self._ultimo_uso_por_pessoa(conn)
        resultado = []
        for app in conectados:
            do_app = [usos[e] for e in app.emails if e in usos]
            resultado.append(
                Aplicativo(
                    app.client_id,
                    app.nome,
                    app.pessoas,
                    app.desde,
                    max(do_app) if do_app else None,
                )
            )
        return resultado

    def _do_cache_hoje(self, conn: psycopg.Connection[tuple[object, ...]]) -> int:
        hoje = self._agora().astimezone(FUSO).date()
        inicio = datetime.combine(hoje, datetime.min.time(), tzinfo=FUSO)
        linha = conn.execute(
            "select count(*) from mcp_log.consultas where sistema = %s and cache and quando >= %s",
            (self._config.sistema, inicio),
        ).fetchone()
        return 0 if linha is None else int(cast(int, linha[0]))

    def consultas(self, conn: psycopg.Connection[tuple[object, ...]]) -> tuple[Consulta, ...]:
        linhas = conn.execute(
            "select quando, usuario, recusada, motivo, linhas, duracao_ms, cache, ferramenta "
            "from mcp_log.consultas where sistema = %s order by quando desc, id desc limit %s",
            (self._config.sistema, MAX_CONSULTAS),
        ).fetchall()
        resultado = []
        for quando, usuario, recusada, motivo, qtd, duracao, do_cache, ferramenta in linhas:
            situacao, texto = _situacao(bool(recusada), None if motivo is None else str(motivo))
            nomes = (self._sistema.rotulo(str(ferramenta)),)
            resultado.append(
                Consulta(
                    cast(datetime, quando),
                    str(usuario),
                    nomes,
                    cast("int | None", qtd),
                    cast("int | None", duracao),
                    situacao,
                    texto,
                    bool(do_cache),
                )
            )
        return tuple(resultado)

    def visao(self, *, serie: bool = True) -> Visao:
        """Tudo o que o painel mostra. `serie=False` (atualização ao vivo) pula os 14 dias."""
        agora = self._agora()
        hoje = agora.astimezone(FUSO).date()
        aplicativos = self.aplicativos()
        resumo = relatorio_uso.resumir(
            self._config,
            DIAS_DO_GRAFICO if serie else 1,
            agora.astimezone(FUSO),
            sistema=self._config.sistema,
        )
        do_dia = next((i for i in resumo["por_dia"] if i["dia"] == hoje.isoformat()), None)
        with self._conectar_log() as conn:
            do_cache = self._do_cache_hoje(conn)
            consultas = self.consultas(conn)
        numeros = Numeros(
            perguntas=0 if do_dia is None else int(do_dia["perguntas"]),
            recusadas=0 if do_dia is None else int(do_dia["recusadas"]),
            tempo_medio_ms=None if do_dia is None else do_dia["tempo_medio_ms"],
            do_cache=do_cache,
        )
        return Visao(
            calcular_estado(aplicativos, agora),
            tuple(aplicativos),
            numeros,
            consultas,
            serie_completa(resumo["por_dia"], hoje) if serie else (),
        )

    def desconectar(self, client_id: str) -> int:
        return self._armazem.revogar_aplicativo(client_id, self._config.sistema)

    def csv_do_periodo(self, periodo: Periodo) -> str:
        """O CSV do `log exportar`, em texto. Recusa período grande demais ou lotado."""
        if (periodo.ate - periodo.de).days + 1 > MAX_DIAS_CSV:
            raise PainelError(f"Escolha no máximo {MAX_DIAS_CSV} dias de cada vez.")
        saida = io.StringIO(newline="")
        escritor = csv.writer(saida, lineterminator="\r\n")
        escritor.writerow(COLUNAS)
        for total, linha in enumerate(
            ExportadorLog(self._config).consultas(periodo, None, self._config.sistema), 1
        ):
            if total > MAX_LINHAS_CSV:
                raise PainelError(
                    "Há consultas demais nesse período. Escolha menos dias ou use o comando "
                    "`log exportar` no terminal."
                )
            escritor.writerow(linha)
        return saida.getvalue()
