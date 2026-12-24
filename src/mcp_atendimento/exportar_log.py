"""Exporta o log de consultas de um período para um CSV (prestação de contas, LGPD).

Uso: `python -m mcp_atendimento log exportar --de AAAA-MM-DD --ate AAAA-MM-DD [--usuario EMAIL]`.

Regras:
- Entra no banco só como `atend_relatorio`, que apenas lê o log. Não grava nada e não enxerga os
  dados do sistema: o resultado das consultas nem existe aqui, então nunca vai para o arquivo.
- O período vale do começo do dia `--de` ao fim do dia `--ate` (os dois dias entram), no horário
  de São Paulo. As datas do arquivo também saem nesse horário.
- O arquivo é criado só para o dono (permissão 600) e nunca sobrescreve outro.
- Texto que um programa de planilha entenderia como fórmula (começa com = + - @) ganha uma
  aspa simples na frente, para o arquivo não executar nada ao ser aberto.
"""

from __future__ import annotations

import argparse
import csv
import os
import re
import sys
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta
from pathlib import Path
from typing import IO, TextIO, cast
from zoneinfo import ZoneInfo

import psycopg

from mcp_atendimento.config import Config, ConfigError, ambiente, carregar

FUSO = ZoneInfo("America/Sao_Paulo")
COLUNAS = (
    "data",
    "usuario",
    "sistema",
    "ferramenta",
    "periodo",
    "situacao",
    "motivo",
    "linhas",
    "duracao_ms",
    "cache",
)
FORMATO_DATA = "AAAA-MM-DD"
EXEMPLO_DATA = "2026-12-31"
LOTE = 1000

_DATA = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_CONTROLE = re.compile(r"[\x00-\x1f\x7f]")
_INICIO_DE_FORMULA = ("=", "+", "-", "@", "\t", "\r")


class ExportarError(Exception):
    """Pedido inválido ou recusado, com mensagem que a pessoa pode ler."""


@dataclass(frozen=True)
class Periodo:
    de: date
    ate: date

    @property
    def inicio(self) -> datetime:
        return datetime.combine(self.de, time.min, tzinfo=FUSO)

    @property
    def fim(self) -> datetime:
        """Primeiro instante depois do último dia (o fim não entra na consulta)."""
        return datetime.combine(self.ate + timedelta(days=1), time.min, tzinfo=FUSO)


def _ler_data(texto: str, opcao: str) -> date:
    ajuda = f"Use o formato {FORMATO_DATA}, por exemplo {opcao} {EXEMPLO_DATA}."
    if not _DATA.fullmatch(texto.strip()):
        raise ExportarError(f"Data inválida em {opcao}. {ajuda}")
    try:
        return date.fromisoformat(texto.strip())
    except ValueError as erro:
        raise ExportarError(
            f"A data {texto.strip()!r} em {opcao} não existe no calendário. {ajuda}"
        ) from erro


def montar_periodo(de: str, ate: str) -> Periodo:
    inicio = _ler_data(de, "--de")
    fim = _ler_data(ate, "--ate")
    if inicio > fim:
        raise ExportarError(
            f"O período está invertido: --de ({inicio}) vem depois de --ate ({fim}). "
            f"Use {FORMATO_DATA} e coloque a data mais antiga em --de."
        )
    return Periodo(inicio, fim)


def _validar_usuario(usuario: str | None) -> str | None:
    if usuario is None:
        return None
    usuario = usuario.strip()
    if not usuario or len(usuario) > 254 or _CONTROLE.search(usuario):
        raise ExportarError(
            "O valor de --usuario está vazio ou inválido. Informe o e-mail da pessoa."
        )
    return usuario


def _texto_seguro(valor: str | None) -> str:
    if valor is None:
        return ""
    if valor.lstrip().startswith(_INICIO_DE_FORMULA):
        return "'" + valor
    return valor


def _linha_csv(
    quando: datetime,
    usuario: str,
    sistema: str,
    ferramenta: str,
    periodo: str,
    recusada: bool,
    motivo: str | None,
    linhas: int | None,
    duracao_ms: int | None,
    cache: bool,
) -> list[str]:
    return [
        quando.astimezone(FUSO).isoformat(timespec="seconds"),
        _texto_seguro(usuario),
        _texto_seguro(sistema),
        _texto_seguro(ferramenta),
        _texto_seguro(periodo),
        "recusada" if recusada else "aceita",
        _texto_seguro(motivo),
        "" if linhas is None else str(linhas),
        "" if duracao_ms is None else str(duracao_ms),
        "sim" if cache else "não",
    ]


_CONSULTA = (
    "select quando, usuario, sistema, ferramenta, periodo, recusada, motivo, linhas, duracao_ms, "
    "cache from mcp_log.consultas where quando >= %s and quando < %s"
)


class ExportadorLog:
    def __init__(self, config: Config) -> None:
        if not config.relatorio_senha:
            raise ConfigError("Falta a variável de ambiente MCP_RELATORIO_SENHA.")
        self._config = config
        # Nunca usa o socket do administrador: entra pela rede local, com senha.
        self._host = "localhost" if config.pg_host.startswith("/") else config.pg_host

    def _conectar(self) -> psycopg.Connection[tuple[object, ...]]:
        return psycopg.connect(
            host=self._host,
            port=self._config.pg_port,
            dbname=self._config.pg_database,
            user=self._config.relatorio_usuario,
            password=self._config.relatorio_senha,
            connect_timeout=5,
            application_name="mcp-atendimento-relatorio",
        )

    def consultas(
        self, periodo: Periodo, usuario: str | None, sistema: str | None = None
    ) -> Iterator[list[str]]:
        """Devolve as linhas do CSV, uma a uma, sem carregar o período inteiro na memória."""
        comando = _CONSULTA
        parametros: list[object] = [periodo.inicio, periodo.fim]
        if usuario is not None:
            comando += " and usuario = %s"
            parametros.append(usuario)
        if sistema is not None:
            comando += " and sistema = %s"
            parametros.append(sistema)
        comando += " order by quando, id"
        with self._conectar() as conn, conn.cursor(name="exportar_log") as cur:
            cur.itersize = LOTE
            cur.execute(comando, parametros)
            for quando, usr, sis, ferr, per, recusada, motivo, linhas, duracao, do_cache in cur:
                yield _linha_csv(
                    cast(datetime, quando),
                    str(usr),
                    str(sis),
                    str(ferr),
                    str(per),
                    bool(recusada),
                    None if motivo is None else str(motivo),
                    cast("int | None", linhas),
                    cast("int | None", duracao),
                    bool(do_cache),
                )


def nome_padrao(periodo: Periodo) -> Path:
    return Path(f"log-consultas_{periodo.de}_{periodo.ate}.csv")


def _abrir_novo(caminho: Path) -> IO[str]:
    try:
        descritor = os.open(caminho, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as erro:
        raise ExportarError(
            f"O arquivo {caminho} já existe e não foi alterado. Escolha outro nome com --saida "
            "ou apague o antigo."
        ) from erro
    except OSError as erro:
        raise ExportarError(f"Não consegui criar o arquivo {caminho}: {erro.strerror}.") from erro
    return os.fdopen(descritor, "w", encoding="utf-8", newline="")


def exportar(
    config: Config,
    periodo: Periodo,
    destino: Path,
    usuario: str | None = None,
) -> int:
    """Grava o CSV em `destino` (que não pode existir) e devolve quantas consultas foram."""
    exportador = ExportadorLog(config)
    arquivo = _abrir_novo(destino)
    total = 0
    try:
        with arquivo:
            escritor = csv.writer(arquivo, lineterminator="\r\n")
            escritor.writerow(COLUNAS)
            for linha in exportador.consultas(periodo, usuario):
                escritor.writerow(linha)
                total += 1
    except BaseException:
        destino.unlink(missing_ok=True)  # não deixa arquivo pela metade
        raise
    return total


def _montar_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m mcp_atendimento log",
        description="Log de consultas do conector.",
    )
    sub = parser.add_subparsers(dest="comando", required=True)
    exp = sub.add_parser(
        "exportar",
        help="gera um CSV com as consultas de um período (nunca inclui o resultado delas)",
    )
    exp.add_argument("--de", required=True, metavar=FORMATO_DATA, help="primeiro dia (entra)")
    exp.add_argument("--ate", required=True, metavar=FORMATO_DATA, help="último dia (entra)")
    exp.add_argument("--usuario", help="só as consultas desta pessoa (e-mail, como está no log)")
    exp.add_argument(
        "--saida",
        type=Path,
        help="onde gravar (padrão: log-consultas_<de>_<ate>.csv nesta pasta; não sobrescreve)",
    )
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    saida: TextIO | None = None,
    erro: TextIO | None = None,
    env: dict[str, str] | None = None,
) -> int:
    saida = saida or sys.stdout
    erro = erro or sys.stderr
    args = _montar_parser().parse_args(argv)
    try:
        periodo = montar_periodo(args.de, args.ate)
        usuario = _validar_usuario(args.usuario)
        config = carregar(ambiente() if env is None else env)
        destino: Path = args.saida or nome_padrao(periodo)
        total = exportar(config, periodo, destino, usuario)
    except (ExportarError, ConfigError) as problema:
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
        print("Erro: o banco recusou a leitura do log. Nada foi gravado.", file=erro)
        return 1
    print(f"{total} consulta(s) de {periodo.de} a {periodo.ate} gravadas em {destino}.", file=saida)
    print("O arquivo tem e-mails: guarde-o com cuidado.", file=saida)
    return 0
