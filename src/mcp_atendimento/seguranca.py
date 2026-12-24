"""Registro dos ataques barrados em `mcp_log.seguranca`.

Cada pedido recusado nos endereços de login (/authorize, /token, /revoke, /register, /entrar) e
no /mcp (sem Bearer, Bearer inválido, Host estranho...) vira uma linha `ataque_barrado` com um nome
curto (`endpoint:motivo`), a origem da conexão e a hora. Nunca vai para o log o conteúdo do
pedido: nem token, nem senha, nem código, nem `state`, nem e-mail em texto.

Como funciona: um middleware (`VigiaSeguranca`) olha a resposta que o servidor já decidiu dar. Se
for uma recusa, ele grava o evento ANTES de entregar a resposta (assim, quem foi barrado e o log
nunca ficam fora de ordem). Se o banco falhar, a recusa continua valendo e só o aviso (sem dados)
vai para o log do programa.

Para não encher o banco quando alguém insiste, o mesmo ataque vindo da mesma origem é gravado no
máximo uma vez por segundo.

Comando: `python -m mcp_atendimento log seguranca [--horas N] [--json]` mostra os ataques barrados.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import logging
import re
import sys
import threading
import time
from collections.abc import Callable, Sequence
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime
from typing import Any, TextIO, cast
from urllib.parse import parse_qs, urlparse

import anyio.to_thread
import psycopg
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from mcp_atendimento.config import Config, ConfigError, ambiente, carregar
from mcp_atendimento.exportar_log import FUSO

_logger = logging.getLogger("mcp_atendimento.seguranca")

CANAIS = ("oauth", "painel", "mcp", "conta", "webhook")
TIPOS_DE_PESSOA = ("pessoa_criada", "pessoa_alterada", "senha_trocada")
INTERVALO_REPETIDO = 1.0
INTERVALO_DO_WEBHOOK = 60.0
MAX_CHAVES_RECENTES = 5000
MAX_CORPO_ANALISADO = 16 * 1024

_NOME_ATAQUE = re.compile(r"^[a-z0-9_:.-]{1,80}$")
_CODIGO_ERRO = re.compile(r"^[a-z_]{1,40}$")

CAMINHOS = {
    "/mcp": ("mcp", "mcp"),
    "/authorize": ("authorize", "oauth"),
    "/token": ("token", "oauth"),
    "/revoke": ("revoke", "oauth"),
    "/register": ("register", "oauth"),
    "/entrar": ("entrar", "oauth"),
    "/webhook/whatsapp": ("webhook", "webhook"),
}

Conexao = psycopg.Connection[tuple[object, ...]]


@dataclass(frozen=True)
class EventoAtaque:
    quando: datetime
    canal: str
    ataque: str
    origem: str | None


def _texto(valor: object) -> str | None:
    return None if valor is None else str(valor)


def chave_do_email(chave: bytes, email: str) -> str:
    """O e-mail digitado vira um HMAC (a mesma conta do freio de tentativas)."""
    texto = "bloqueio-usuario:" + email.strip().lower()
    return hmac.new(chave, texto.encode("utf-8"), hashlib.sha256).hexdigest()


class RegistroSeguranca:
    def __init__(
        self,
        config: Config,
        relogio: Callable[[], float] = time.time,
        agora_monotono: Callable[[], float] = time.monotonic,
    ) -> None:
        if not config.auth_senha:
            raise ConfigError("Falta a variável de ambiente MCP_AUTH_SENHA.")
        if not config.chave_totp.strip():
            raise ConfigError("Falta MCP_CHAVE_TOTP: ela também protege o log de segurança.")
        self._config = config
        self._relogio = relogio
        self._monotono = agora_monotono
        self._host = "localhost" if config.pg_host.startswith("/") else config.pg_host
        self._chave = config.chave_totp.strip().encode("utf-8")
        self._recentes: dict[tuple[str, str], float] = {}
        self._trava = threading.Lock()

    def _conectar(self) -> Conexao:
        return psycopg.connect(
            host=self._host,
            port=self._config.pg_port,
            dbname=self._config.pg_database,
            user=self._config.auth_usuario,
            password=self._config.auth_senha,
            connect_timeout=5,
            application_name="mcp-atendimento-seguranca",
        )

    def _repetido(self, quem: str, ataque: str, intervalo: float = INTERVALO_REPETIDO) -> bool:
        agora = self._monotono()
        with self._trava:
            antes = self._recentes.get((quem, ataque))
            if antes is not None and agora - antes < intervalo:
                return True
            if len(self._recentes) >= MAX_CHAVES_RECENTES:
                self._recentes.clear()
            self._recentes[(quem, ataque)] = agora
        return False

    def registrar(
        self,
        ataque: str,
        canal: str,
        origem: str | None = None,
        email: str | None = None,
    ) -> bool:
        """Grava um ataque barrado. Devolve False se foi só uma repetição (não gravou)."""
        if not _NOME_ATAQUE.match(ataque) or canal not in CANAIS:
            raise ValueError("Nome de ataque ou canal inválido.")
        chave_usuario = None if not email else chave_do_email(self._chave, email)
        if canal == "webhook":
            # Endereço aberto: um registro por motivo por minuto, venha de quantos lugares vier.
            repetido = self._repetido("webhook", ataque, INTERVALO_DO_WEBHOOK)
        else:
            repetido = self._repetido(origem or chave_usuario or "-", ataque)
        if repetido:
            return False
        with self._conectar() as conn:
            conn.execute(
                "insert into mcp_log.seguranca (quando, tipo, canal, chave_usuario, origem, "
                "ataque) values (to_timestamp(%s), 'ataque_barrado', %s, %s, %s, %s)",
                (self._relogio(), canal, chave_usuario, origem, ataque),
            )
        return True

    def registrar_config(self, usuario_id: int, resumo: str, origem: str | None = None) -> None:
        """Guarda quem mudou a configuração do sistema e um resumo curto (só nomes e contagens)."""
        if not _NOME_ATAQUE.match(resumo):
            raise ValueError("Resumo da mudança inválido.")
        with self._conectar() as conn:
            conn.execute(
                "insert into mcp_log.seguranca (quando, tipo, canal, usuario_id, origem, ataque) "
                "values (to_timestamp(%s), 'config_alterada', 'painel', %s, %s, %s)",
                (self._relogio(), usuario_id, origem, resumo),
            )

    def registrar_pessoa(
        self,
        tipo: str,
        usuario_id: int,
        resumo: str,
        canal: str = "painel",
        origem: str | None = None,
    ) -> None:
        """Guarda que uma pessoa foi criada, mudada ou trocou a senha. `usuario_id` é de quem a
        mudança trata; `resumo` é um nome curto (ex.: `desativar:por:12`), nunca senha ou link."""
        if tipo not in TIPOS_DE_PESSOA or canal not in CANAIS or not _NOME_ATAQUE.match(resumo):
            raise ValueError("Registro de pessoa inválido.")
        with self._conectar() as conn:
            conn.execute(
                "insert into mcp_log.seguranca (quando, tipo, canal, usuario_id, origem, ataque) "
                "values (to_timestamp(%s), %s, %s, %s, %s, %s)",
                (self._relogio(), tipo, canal, usuario_id, origem, resumo),
            )

    def registrar_sem_falhar(
        self,
        ataque: str,
        canal: str,
        origem: str | None = None,
        email: str | None = None,
    ) -> None:
        """Como `registrar`, mas o erro do banco só vira aviso (a recusa já foi decidida)."""
        try:
            self.registrar(ataque, canal, origem, email)
        except psycopg.Error as erro:
            _logger.error("ataque barrado não registrado (%s)", type(erro).__name__)

    def recentes(self, horas: int = 24, limite: int = 200) -> list[EventoAtaque]:
        """Ataques barrados das últimas horas, do mais novo ao mais antigo."""
        limite = max(1, min(limite, 1000))
        agora = self._relogio()
        with self._conectar() as conn:
            linhas = conn.execute(
                "select quando, canal, ataque, origem from mcp_log.seguranca "
                "where tipo = 'ataque_barrado' and quando > to_timestamp(%s) "
                "and quando <= to_timestamp(%s) order by quando desc, id desc limit %s",
                (agora - horas * 3600, agora, limite),
            ).fetchall()
        return [
            EventoAtaque(cast(datetime, quando), str(canal), str(ataque), _texto(origem))
            for quando, canal, ataque, origem in linhas
        ]


# --- o motivo que as camadas de dentro anotam para o middleware ---

_MOTIVO: ContextVar[dict[str, str] | None] = ContextVar("motivo_recusa", default=None)


def anotar(chave: str, valor: str) -> None:
    """Quem recusa por dentro (ex.: token de outro sistema) diz o motivo exato ao middleware."""
    caixa = _MOTIVO.get()
    if caixa is not None:
        caixa[chave] = valor


def _cabecalho(cabecalhos: list[tuple[bytes, bytes]], nome: bytes) -> str:
    for chave, valor in cabecalhos:
        if chave.lower() == nome:
            return valor.decode("latin-1")
    return ""


def _codigo_json(corpo: bytes) -> str | None:
    try:
        dados: Any = json.loads(corpo)
    except ValueError:
        return None
    codigo = dados.get("error") if isinstance(dados, dict) else None
    return codigo if isinstance(codigo, str) and _CODIGO_ERRO.match(codigo) else None


def classificar(
    endpoint: str,
    status: int,
    resposta: list[tuple[bytes, bytes]],
    corpo: bytes,
    pedido: list[tuple[bytes, bytes]],
    notas: dict[str, str],
) -> str | None:
    """Nome do ataque (`endpoint:motivo`) ou None se a resposta não é uma recusa a registrar."""
    if endpoint == "authorize" and status in (301, 302, 303, 307):
        consulta = parse_qs(urlparse(_cabecalho(resposta, b"location")).query)
        codigo = (consulta.get("error") or [""])[0]
        return f"authorize:{codigo}" if _CODIGO_ERRO.match(codigo) else None
    if endpoint == "revoke" and status == 200:
        dono, quem = notas.get("cliente_do_token"), notas.get("cliente_autenticado")
        if dono is not None and quem is not None and dono != quem:
            return "revoke:token_de_outro_aplicativo"
        return None
    if status < 400:
        return None
    if endpoint == "webhook":
        if status == 503:
            return None  # banco fora do ar não é ataque: a Meta manda de novo
        return f"webhook:{notas.get('motivo') or f'http_{status}'}"
    if endpoint == "mcp":
        motivo = notas.get("motivo")
        if motivo and _CODIGO_ERRO.match(motivo):
            return f"mcp:{motivo}"
        if status == 401:
            tem_bearer = bool(_cabecalho(pedido, b"authorization").strip())
            return "mcp:token_invalido" if tem_bearer else "mcp:sem_token"
        nomes = {403: "proibido", 404: "sessao_invalida", 421: "host_invalido"}
        if status == 400 and b"host" in corpo.lower():
            return "mcp:host_invalido"
        return f"mcp:{nomes.get(status, f'http_{status}')}"
    if endpoint == "entrar":
        if status == 401 or (status == 429 and _cabecalho(resposta, b"retry-after")):
            return None  # falha de senha e bloqueio já têm o seu próprio registro (bloqueio.py)
        motivos = {400: "pedido_invalido", 403: "csrf_invalido", 429: "tentativas_demais"}
        return f"entrar:{motivos.get(status, f'http_{status}')}"
    erro = _codigo_json(corpo)
    return f"{endpoint}:{erro or f'http_{status}'}"


class VigiaSeguranca:
    """Middleware ASGI: grava cada recusa dos endereços de login e do /mcp, antes de responder."""

    def __init__(self, app: ASGIApp, registro: RegistroSeguranca) -> None:
        self.app = app
        self._registro = registro

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        achado = (
            CAMINHOS.get(str(scope.get("path", "")).rstrip("/"))
            if scope["type"] == "http"
            else None
        )
        if achado is None:
            await self.app(scope, receive, send)
            return
        endpoint, canal = achado
        caixa: dict[str, str] = {}
        marca = _MOTIVO.set(caixa)
        retidas: list[Message] = []
        decisao: dict[str, Any] = {"retendo": False, "status": 0, "cabecalhos": []}
        corpo = bytearray()

        async def enviar(mensagem: Message) -> None:
            if mensagem["type"] == "http.response.start":
                status = int(mensagem["status"])
                cabecalhos = list(mensagem.get("headers", []))
                decisao.update(status=status, cabecalhos=cabecalhos)
                # Só retém recusas e redirecionamentos do /authorize; o resto (inclusive o
                # fluxo contínuo do MCP) passa direto.
                if (
                    status >= 400
                    or (endpoint, status) == ("revoke", 200)
                    or (endpoint == "authorize" and 300 <= status < 400)
                ):
                    decisao["retendo"] = True
                    retidas.append(mensagem)
                    return
            elif decisao["retendo"] and mensagem["type"] == "http.response.body":
                retidas.append(mensagem)
                if len(corpo) < MAX_CORPO_ANALISADO:
                    corpo.extend(mensagem.get("body", b""))
                if mensagem.get("more_body", False):
                    return
                await self._registrar(endpoint, canal, scope, decisao, bytes(corpo), caixa)
                for pendente in retidas:
                    await send(pendente)
                retidas.clear()
                decisao["retendo"] = False
                return
            await send(mensagem)

        try:
            await self.app(scope, receive, enviar)
        finally:
            _MOTIVO.reset(marca)

    async def _registrar(
        self,
        endpoint: str,
        canal: str,
        scope: Scope,
        decisao: dict[str, Any],
        corpo: bytes,
        notas: dict[str, str],
    ) -> None:
        ataque = classificar(
            endpoint,
            int(decisao["status"]),
            decisao["cabecalhos"],
            corpo,
            list(scope.get("headers", [])),
            notas,
        )
        if ataque is None:
            return
        cliente = scope.get("client")
        origem = str(cliente[0]) if cliente else "?"
        await anyio.to_thread.run_sync(self._registro.registrar_sem_falhar, ataque, canal, origem)


HORAS_MAXIMO = 24 * 90


def montar_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m mcp_atendimento log seguranca",
        description="Mostra os ataques barrados (pedidos recusados do login e do /mcp).",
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
        eventos = RegistroSeguranca(carregar(ambiente() if env is None else env)).recentes(
            args.horas
        )
    except ConfigError as erro_config:
        print(f"Não foi possível mostrar os ataques: {erro_config}", file=erro)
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
                "canal": e.canal,
                "ataque": e.ataque,
                "origem": e.origem,
            }
            for e in eventos
        ]
        print(json.dumps(itens, ensure_ascii=False, indent=2), file=saida)
        return 0
    if not eventos:
        print(f"Nenhum ataque barrado nas últimas {args.horas} hora(s).", file=saida)
        return 0
    for e in eventos:
        hora = e.quando.astimezone(FUSO).strftime("%d/%m/%Y %H:%M:%S")
        print(f"{hora}  {e.canal:<5}  {e.ataque:<42}  origem {e.origem or '-'}", file=saida)
    return 0
