"""Resumo de uso do conector, só com números agregados.

Uso: `uv run python -m mcp_atendimento log resumo [--dias 30] [--json]`.

Regras:
- Entra no banco só como `atend_relatorio` (só lê o log). A soma é feita no próprio banco: o
  motivo da recusa nunca chega até aqui.
- O período são os últimos N dias, contando hoje, no horário de São Paulo.
- O tempo médio considera só as consultas aceitas que registraram duração e não vieram do cache.
- Sem consultas no período, o comando avisa em vez de dar erro.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta
from typing import Any, TextIO, cast

import psycopg

from mcp_atendimento.config import Config, ConfigError, ambiente, carregar
from mcp_atendimento.exportar_log import FUSO

DIAS_PADRAO = 30
DIAS_MAXIMO = 3650

_CONSULTA = (
    "select (quando at time zone 'America/Sao_Paulo')::date as dia, usuario, "
    "count(*) as perguntas, "
    "count(*) filter (where recusada) as recusadas, "
    "coalesce(sum(duracao_ms) filter (where not recusada and not cache), 0) as soma_ms, "
    "count(duracao_ms) filter (where not recusada and not cache) as com_duracao "
    "from mcp_log.consultas where quando >= %s and quando < %s "
    "and (%s::text is null or sistema = %s) "
    "group by 1, 2 order by 1, 2"
)


class ResumoError(Exception):
    """Pedido inválido, com mensagem que a pessoa pode ler."""


@dataclass
class _Soma:
    perguntas: int = 0
    recusadas: int = 0
    soma_ms: int = 0
    com_duracao: int = 0

    def somar(self, perguntas: int, recusadas: int, soma_ms: int, com_duracao: int) -> None:
        self.perguntas += perguntas
        self.recusadas += recusadas
        self.soma_ms += soma_ms
        self.com_duracao += com_duracao

    def tempo_medio_ms(self) -> float | None:
        if self.com_duracao == 0:
            return None
        return round(self.soma_ms / self.com_duracao, 1)

    def como_dict(self) -> dict[str, Any]:
        return {
            "perguntas": self.perguntas,
            "recusadas": self.recusadas,
            "tempo_medio_ms": self.tempo_medio_ms(),
        }


def validar_dias(dias: int) -> int:
    if dias < 1 or dias > DIAS_MAXIMO:
        raise ResumoError(f"O valor de --dias precisa estar entre 1 e {DIAS_MAXIMO}.")
    return dias


def _periodo(dias: int, agora: datetime) -> tuple[date, date, datetime, datetime]:
    hoje = agora.astimezone(FUSO).date()
    primeiro = hoje - timedelta(days=dias - 1)
    inicio = datetime.combine(primeiro, time.min, tzinfo=FUSO)
    fim = datetime.combine(hoje + timedelta(days=1), time.min, tzinfo=FUSO)
    return primeiro, hoje, inicio, fim


def resumir(
    config: Config,
    dias: int = DIAS_PADRAO,
    agora: datetime | None = None,
    sistema: str | None = None,
) -> dict[str, Any]:
    """Devolve o resumo do período. Só números e nomes de pessoas (e-mails), nunca valores."""
    validar_dias(dias)
    if not config.relatorio_senha:
        raise ConfigError("Falta a variável de ambiente MCP_RELATORIO_SENHA.")
    primeiro, ultimo, inicio, fim = _periodo(dias, agora or datetime.now(FUSO))
    # Nunca usa o socket do administrador: entra pela rede local, com senha.
    host = "localhost" if config.pg_host.startswith("/") else config.pg_host
    with psycopg.connect(
        host=host,
        port=config.pg_port,
        dbname=config.pg_database,
        user=config.relatorio_usuario,
        password=config.relatorio_senha,
        connect_timeout=5,
        application_name="mcp-atendimento-resumo",
    ) as conn:
        linhas = conn.execute(_CONSULTA, (inicio, fim, sistema, sistema)).fetchall()

    total = _Soma()
    por_pessoa: dict[str, _Soma] = {}
    por_dia: dict[date, _Soma] = {}
    detalhe: list[dict[str, Any]] = []
    for dia, usuario, perguntas, recusadas, soma_ms, com_duracao in linhas:
        numeros = (int(perguntas), int(recusadas), int(soma_ms), int(com_duracao))
        celula = _Soma()
        celula.somar(*numeros)
        total.somar(*numeros)
        por_pessoa.setdefault(str(usuario), _Soma()).somar(*numeros)
        por_dia.setdefault(cast(date, dia), _Soma()).somar(*numeros)
        detalhe.append({"dia": cast(date, dia).isoformat(), "usuario": str(usuario)})
        detalhe[-1].update(celula.como_dict())

    resumo: dict[str, Any] = {
        "periodo": {"de": primeiro.isoformat(), "ate": ultimo.isoformat(), "dias": dias},
        "total": {**total.como_dict(), "aceitas": total.perguntas - total.recusadas},
        "por_pessoa": [
            {"usuario": usuario, **soma.como_dict()}
            for usuario, soma in sorted(por_pessoa.items(), key=lambda item: item[0])
        ],
        "por_dia": [
            {"dia": dia.isoformat(), **soma.como_dict()} for dia, soma in sorted(por_dia.items())
        ],
        "por_pessoa_dia": detalhe,
    }
    if total.perguntas == 0:
        resumo["mensagem"] = f"Nenhuma pergunta nos últimos {dias} dia(s) ({primeiro} a {ultimo})."
    return resumo


def _tempo(ms: float | None) -> str:
    if ms is None:
        return "sem dado"
    return f"{ms:.0f} ms"


def formatar_texto(resumo: dict[str, Any]) -> str:
    periodo = resumo["periodo"]
    linhas = [f"Uso do conector de {periodo['de']} a {periodo['ate']} ({periodo['dias']} dia(s))"]
    if "mensagem" in resumo:
        linhas.append(resumo["mensagem"])
        return "\n".join(linhas) + "\n"
    total = resumo["total"]
    linhas += [
        "",
        f"Perguntas: {total['perguntas']}",
        f"Aceitas: {total['aceitas']}",
        f"Recusadas: {total['recusadas']}",
        f"Tempo médio das aceitas: {_tempo(total['tempo_medio_ms'])}",
        "",
        "Por pessoa:",
    ]
    for item in resumo["por_pessoa"]:
        linhas.append(
            f"  {item['usuario']}: {item['perguntas']} pergunta(s), "
            f"{item['recusadas']} recusada(s), tempo médio {_tempo(item['tempo_medio_ms'])}"
        )
    linhas += ["", "Por dia:"]
    for item in resumo["por_dia"]:
        linhas.append(
            f"  {item['dia']}: {item['perguntas']} pergunta(s), "
            f"{item['recusadas']} recusada(s), tempo médio {_tempo(item['tempo_medio_ms'])}"
        )
    return "\n".join(linhas) + "\n"


def montar_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m mcp_atendimento log resumo",
        description="Resumo de uso do conector: só números agregados, sem valores.",
    )
    parser.add_argument(
        "--dias", type=int, default=DIAS_PADRAO, help=f"últimos N dias (padrão {DIAS_PADRAO})"
    )
    parser.add_argument("--json", action="store_true", help="mostra em JSON em vez de texto")
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    saida: TextIO | None = None,
    erro: TextIO | None = None,
    env: dict[str, str] | None = None,
    agora: datetime | None = None,
) -> int:
    saida = saida or sys.stdout
    erro = erro or sys.stderr
    args = montar_parser().parse_args(argv)
    try:
        validar_dias(args.dias)
        config = carregar(ambiente() if env is None else env)
        resumo = resumir(config, args.dias, agora)
    except (ResumoError, ConfigError) as problema:
        print(f"Erro: {problema}", file=erro)
        return 1
    except psycopg.OperationalError:
        print(
            "Erro: não consegui entrar no banco como atend_relatorio. Confira se o Postgres está "
            "ligado, se o banco foi criado (README, passo 3) e se MCP_RELATORIO_SENHA está no "
            ".env.",
            file=erro,
        )
        return 1
    except psycopg.Error:
        print("Erro: o banco recusou a leitura do log.", file=erro)
        return 1
    if args.json:
        print(json.dumps(resumo, ensure_ascii=False, indent=2), file=saida)
    else:
        saida.write(formatar_texto(resumo))
    return 0
