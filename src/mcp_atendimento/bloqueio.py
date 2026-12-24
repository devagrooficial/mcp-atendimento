"""Freio de tentativas do login (OAuth e painel), guardado no banco.

Regras:
- Cada senha, código do celular ou código de recuperação errado vira uma linha em
  `mcp_log.seguranca`. Quando a mesma pessoa (e-mail digitado) junta `bloqueio_max_usuario`
  falhas, ou a mesma origem junta `bloqueio_max_ip`, dentro de `bloqueio_minutos`, grava-se um
  "bloqueio" que vale por esse mesmo tempo a partir da falha que fechou o limite. Enquanto vale,
  o login é recusado sem nem conferir a senha.
- Como o banco guarda tudo, reiniciar o conector não zera a contagem.
- A conta é pelo texto digitado, exista a pessoa ou não: usuário inexistente e senha errada
  recebem sempre a mesma resposta, inclusive no bloqueio.
- Tentativa recusada pelo bloqueio não conta como nova falha (ninguém fica preso para sempre).
- Entrar com sucesso zera a contagem daquela pessoa (não a da origem).
- Nada de senha, código ou e-mail em texto: o e-mail digitado vira um HMAC com a chave do 2FA.
- O relógio é injetado, para os testes usarem hora fixa.
- Se o banco falhar, quem chama recusa o login (falha fechada).
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Literal, TextIO, cast

import psycopg

from mcp_atendimento.config import Config, ConfigError, ambiente, carregar
from mcp_atendimento.exportar_log import FUSO
from mcp_atendimento.seguranca import chave_do_email

Canal = Literal["oauth", "painel", "conta"]
Fator = Literal["senha", "segundo_fator"]

REPETIDA_BLOQUEADA_SEGUNDOS = 60
LIMITE_LISTA = 200

Conexao = psycopg.Connection[tuple[object, ...]]


@dataclass(frozen=True)
class Situacao:
    bloqueado: bool
    espere_segundos: int = 0
    motivo: Literal["usuario", "origem"] | None = None


@dataclass(frozen=True)
class EventoBloqueio:
    quando: datetime
    tipo: str
    canal: str
    pessoa: str | None
    origem: str | None
    motivo: str | None
    bloqueado_ate: datetime | None


def minutos_para_mensagem(segundos: int) -> int:
    return max(1, -(-segundos // 60))


class Bloqueio:
    def __init__(self, config: Config, relogio: Callable[[], float] = time.time) -> None:
        if not config.auth_senha:
            raise ConfigError("Falta a variável de ambiente MCP_AUTH_SENHA.")
        if not config.chave_totp.strip():
            raise ConfigError("Falta MCP_CHAVE_TOTP: ela também protege o registro de tentativas.")
        self._config = config
        self._relogio = relogio
        self._host = "localhost" if config.pg_host.startswith("/") else config.pg_host
        self._chave = config.chave_totp.strip().encode("utf-8")
        self._janela = config.bloqueio_minutos * 60

    def _conectar(self) -> Conexao:
        return psycopg.connect(
            host=self._host,
            port=self._config.pg_port,
            dbname=self._config.pg_database,
            user=self._config.auth_usuario,
            password=self._config.auth_senha,
            connect_timeout=5,
            application_name="mcp-atendimento-bloqueio",
        )

    def chave_do_usuario(self, email: str) -> str:
        return chave_do_email(self._chave, email)

    def _casos(
        self, chave: str, origem: str
    ) -> list[tuple[str, str, int, Literal["usuario", "origem"]]]:
        casos: list[tuple[str, str, int, Literal["usuario", "origem"]]] = [
            ("chave_usuario", chave, self._config.bloqueio_max_usuario, "usuario")
        ]
        if self._config.bloqueio_max_ip > 0:
            casos.append(("origem", origem, self._config.bloqueio_max_ip, "origem"))
        return casos

    def _contar(self, conn: Conexao, coluna: str, valor: str, agora: float) -> int:
        """Falhas dentro da janela (e, no caso da pessoa, depois da última entrada certa)."""
        desde = "to_timestamp(%s)"
        parametros: list[object] = [valor, agora - self._janela]
        if coluna == "chave_usuario":
            desde = (
                "greatest(to_timestamp(%s), coalesce((select max(quando) from mcp_log.seguranca "
                "where tipo = 'login_ok' and chave_usuario = %s and quando <= to_timestamp(%s)),"
                " '-infinity'::timestamptz))"
            )
            parametros += [valor, agora]
        linha = conn.execute(
            "select count(*) from mcp_log.seguranca "  # noqa: S608
            f"where tipo = 'falha_login' and {coluna} = %s and quando > {desde} "
            "and quando <= to_timestamp(%s)",
            [*parametros, agora],
        ).fetchone()
        return 0 if linha is None else int(cast(int, linha[0]))

    def _bloqueado_ate(
        self, conn: Conexao, coluna: str, valor: str, motivo: str, agora: float
    ) -> float | None:
        """Até quando vale o bloqueio ainda ativo desta pessoa ou origem (None se não há)."""
        linha = conn.execute(
            "select extract(epoch from max(bloqueado_ate)) from mcp_log.seguranca "  # noqa: S608
            f"where tipo = 'bloqueio' and motivo = %s and {coluna} = %s "
            "and quando <= to_timestamp(%s) and bloqueado_ate > to_timestamp(%s)",
            (motivo, valor, agora, agora),
        ).fetchone()
        if linha is None or linha[0] is None:
            return None
        return float(cast(float, linha[0]))

    def _situacao(self, conn: Conexao, chave: str, origem: str, agora: float) -> Situacao:
        pior = Situacao(False)
        for coluna, valor, _, motivo in self._casos(chave, origem):
            ate = self._bloqueado_ate(conn, coluna, valor, motivo, agora)
            if ate is not None:
                espere = max(1, int(ate - agora + 0.999))
                if espere > pior.espere_segundos:
                    pior = Situacao(True, espere, motivo)
        return pior

    def verificar(self, email: str, origem: str, canal: Canal) -> Situacao:
        """Diz se este e-mail ou esta origem está bloqueado agora. Registra a tentativa barrada."""
        agora = self._relogio()
        chave = self.chave_do_usuario(email)
        with self._conectar() as conn:
            situacao = self._situacao(conn, chave, origem, agora)
            if situacao.bloqueado:
                repetida = conn.execute(
                    "select 1 from mcp_log.seguranca where tipo = 'tentativa_bloqueada' "
                    "and chave_usuario = %s and origem = %s and canal = %s "
                    "and quando > to_timestamp(%s) and quando <= to_timestamp(%s) limit 1",
                    (chave, origem, canal, agora - REPETIDA_BLOQUEADA_SEGUNDOS, agora),
                ).fetchone()
                if repetida is None:
                    conn.execute(
                        "insert into mcp_log.seguranca (quando, tipo, canal, chave_usuario, "
                        "origem, motivo, bloqueado_ate) values (to_timestamp(%s), "
                        "'tentativa_bloqueada', %s, %s, %s, %s, to_timestamp(%s))",
                        (
                            agora,
                            canal,
                            chave,
                            origem,
                            situacao.motivo,
                            agora + situacao.espere_segundos,
                        ),
                    )
        return situacao

    def registrar_falha(
        self,
        email: str,
        origem: str,
        canal: Canal,
        fator: Fator,
        usuario_id: int | None = None,
    ) -> Situacao:
        """Guarda uma falha de login. Se ela fechou o limite, guarda também o bloqueio."""
        agora = self._relogio()
        chave = self.chave_do_usuario(email)
        with self._conectar() as conn:
            conn.execute(
                "insert into mcp_log.seguranca (quando, tipo, canal, chave_usuario, usuario_id, "
                "origem, fator) values (to_timestamp(%s), 'falha_login', %s, %s, %s, %s, %s)",
                (agora, canal, chave, usuario_id, origem, fator),
            )
            for coluna, valor, maximo, motivo in self._casos(chave, origem):
                if self._bloqueado_ate(conn, coluna, valor, motivo, agora) is not None:
                    continue
                if self._contar(conn, coluna, valor, agora) >= maximo:
                    conn.execute(
                        "insert into mcp_log.seguranca (quando, tipo, canal, chave_usuario, "
                        "usuario_id, origem, motivo, bloqueado_ate) values (to_timestamp(%s), "
                        "'bloqueio', %s, %s, %s, %s, %s, to_timestamp(%s))",
                        (agora, canal, chave, usuario_id, origem, motivo, agora + self._janela),
                    )
            situacao = self._situacao(conn, chave, origem, agora)
        return situacao

    def registrar_entrada(
        self, email: str, origem: str, canal: Canal, usuario_id: int | None = None
    ) -> None:
        """Entrou com sucesso: zera a contagem de falhas daquela pessoa."""
        with self._conectar() as conn:
            conn.execute(
                "insert into mcp_log.seguranca (quando, tipo, canal, chave_usuario, usuario_id, "
                "origem) values (to_timestamp(%s), 'login_ok', %s, %s, %s, %s)",
                (self._relogio(), canal, self.chave_do_usuario(email), usuario_id, origem),
            )

    def bloqueios_recentes(
        self, horas: int = 24, limite: int = 50, canal: Canal | None = None
    ) -> list[EventoBloqueio]:
        """Bloqueios e tentativas barradas das últimas horas, do mais novo ao mais antigo.

        Mostra o e-mail só quando a pessoa está cadastrada (o dono já a conhece); e-mail que não
        existe aparece como "(e-mail não cadastrado)", sem o texto digitado.
        """
        agora = self._relogio()
        limite = max(1, min(limite, LIMITE_LISTA))
        filtro = "" if canal is None else "and s.canal = %s"
        parametros: list[object] = [agora - horas * 3600, agora]
        if canal is not None:
            parametros.append(canal)
        parametros.append(limite)
        with self._conectar() as conn:
            linhas = conn.execute(
                "select s.quando, s.tipo, s.canal, s.chave_usuario, s.origem, s.motivo, "  # noqa: S608
                "s.bloqueado_ate from mcp_log.seguranca s "
                "where s.tipo in ('bloqueio', 'tentativa_bloqueada') "
                "and s.quando > to_timestamp(%s) and s.quando <= to_timestamp(%s) "
                f"{filtro} order by s.quando desc, s.id desc limit %s",
                parametros,
            ).fetchall()
            cadastrados = conn.execute("select email from mcp_auth.usuarios").fetchall()
        por_chave = {self.chave_do_usuario(str(email)): str(email) for (email,) in cadastrados}
        eventos: list[EventoBloqueio] = []
        for quando, tipo, canal_ev, chave, origem, motivo, ate in linhas:
            pessoa = None
            if chave is not None:
                pessoa = por_chave.get(str(chave), "(e-mail não cadastrado)")
            eventos.append(
                EventoBloqueio(
                    cast(datetime, quando),
                    str(tipo),
                    str(canal_ev),
                    pessoa,
                    None if origem is None else str(origem),
                    None if motivo is None else str(motivo),
                    cast("datetime | None", ate),
                )
            )
        return eventos


HORAS_MAXIMO = 24 * 90


def _hora(momento: datetime | None) -> str:
    return "-" if momento is None else momento.astimezone(FUSO).strftime("%d/%m/%Y %H:%M:%S")


def _texto(evento: EventoBloqueio) -> str:
    o_que = "bloqueou" if evento.tipo == "bloqueio" else "tentou entrar bloqueado"
    quem = evento.pessoa or "-"
    motivo = {"usuario": "muitas falhas da pessoa", "origem": "muitas falhas da origem"}.get(
        evento.motivo or "", "-"
    )
    return (
        f"{_hora(evento.quando)}  {evento.canal:<6}  {o_que:<24}  {quem}  "
        f"origem {evento.origem or '-'}  ({motivo})  até {_hora(evento.bloqueado_ate)}"
    )


def montar_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m mcp_atendimento log bloqueios",
        description="Mostra quem foi bloqueado por errar a senha ou o código vezes demais.",
    )
    parser.add_argument("--horas", type=int, default=24, help="quantas horas olhar (padrão 24)")
    parser.add_argument("--json", action="store_true", help="saída em JSON")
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
    args = montar_parser().parse_args(argv)
    try:
        if not 1 <= args.horas <= HORAS_MAXIMO:
            raise ConfigError(f"O valor de --horas precisa estar entre 1 e {HORAS_MAXIMO}.")
        eventos = Bloqueio(carregar(ambiente() if env is None else env)).bloqueios_recentes(
            args.horas
        )
    except ConfigError as erro_config:
        print(f"Não foi possível mostrar os bloqueios: {erro_config}", file=erro)
        return 2
    except psycopg.Error as erro_banco:
        print(
            f"Não consegui ler o banco ({type(erro_banco).__name__}). "
            "Confira se o Postgres está ligado e se a migração do banco foi aplicada.",
            file=erro,
        )
        return 2
    if args.json:
        itens = [
            {
                "quando": e.quando.isoformat(),
                "tipo": e.tipo,
                "canal": e.canal,
                "pessoa": e.pessoa,
                "origem": e.origem,
                "motivo": e.motivo,
                "bloqueado_ate": None if e.bloqueado_ate is None else e.bloqueado_ate.isoformat(),
            }
            for e in eventos
        ]
        print(json.dumps(itens, ensure_ascii=False, indent=2), file=saida)
        return 0
    if not eventos:
        print(f"Nenhum bloqueio nas últimas {args.horas} hora(s).", file=saida)
        return 0
    for e in eventos:
        print(_texto(e), file=saida)
    return 0
