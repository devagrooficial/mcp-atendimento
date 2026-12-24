"""O endereço que a Meta chama quando chega mensagem: /webhook/whatsapp.

Não tem login: quem garante a origem é a assinatura, conferida sobre os bytes recebidos e antes de
ler qualquer coisa. Resposta 503 faz a Meta mandar de novo; 200 encerra o assunto.
"""

from __future__ import annotations

import hmac
import logging
import re
import threading
import time

import anyio
import anyio.to_thread
import psycopg
from mcp.server.transport_security import RequestBodyLimitMiddleware
from starlette.requests import ClientDisconnect, Request
from starlette.responses import PlainTextResponse, Response
from starlette.routing import Route, request_response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from mcp_atendimento.avisos import AvisoInvalidoError, assinatura_confere, ler_aviso
from mcp_atendimento.cofre import Cofre, CofreError, CredencialIlegivelError, LigacaoAberta
from mcp_atendimento.conversas import Conversas
from mcp_atendimento.seguranca import anotar

CAMINHO = "/webhook/whatsapp"
MAX_CORPO = 3 * 1024 * 1024  # o máximo que a Meta envia
AVISOS_AO_MESMO_TEMPO = 4
LEITURAS_AO_MESMO_TEMPO = 20
SEGUNDOS_PARA_CHEGAR = 15.0
SEGUNDOS_DA_LIGACAO = 5.0
_ASSINATURA = re.compile(r"sha256=[0-9a-f]{64}")
_logger = logging.getLogger("mcp_atendimento.webhook")


def _recusar(motivo: str) -> Response:
    anotar("motivo", motivo)
    return PlainTextResponse("Recusado.", 403)


class _Porta:
    """Um objeto, e não uma função: assim o Starlette entrega o pedido cru, sem ler o corpo."""

    def __init__(self, app: ASGIApp) -> None:
        self._app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        await self._app(scope, receive, send)


def _com_prazo(receive: Receive) -> Receive:
    """O corpo inteiro precisa chegar em segundos; quem manda aos poucos é desligado."""
    fim = anyio.current_time() + SEGUNDOS_PARA_CHEGAR
    chegou = False

    async def receber() -> Message:
        nonlocal chegou
        if chegou:
            return await receive()
        with anyio.move_on_after(max(0.0, fim - anyio.current_time())):
            mensagem = await receive()
            chegou = not mensagem.get("more_body", False)
            return mensagem
        return {"type": "http.disconnect"}

    return receber


class Webhook:
    def __init__(self, cofre: Cofre, conversas: Conversas) -> None:
        self._cofre, self._conversas = cofre, conversas
        self._fila = anyio.CapacityLimiter(AVISOS_AO_MESMO_TEMPO)
        self._lendo = 0
        self._trava = threading.Lock()
        self._guardada: tuple[float, int, LigacaoAberta | CofreError] | None = None

    @property
    def rotas(self) -> list[Route]:
        corpo = RequestBodyLimitMiddleware(request_response(self.receber), MAX_CORPO)

        async def porta(scope: Scope, receive: Receive, send: Send) -> None:
            """Barra antes de ler o corpo: sem cara de assinatura, nem os 3 MB entram na memória."""
            assinatura = Request(scope).headers.get("x-hub-signature-256", "")
            if not _ASSINATURA.fullmatch(assinatura):
                await _recusar("sem_assinatura")(scope, receive, send)
                return
            if self._lendo >= LEITURAS_AO_MESMO_TEMPO:
                await PlainTextResponse("Tente de novo.", 503)(scope, receive, send)
                return
            self._lendo += 1
            try:
                await corpo(scope, _com_prazo(receive), send)
            finally:
                self._lendo -= 1

        return [
            Route(CAMINHO, endpoint=self.verificar, methods=["GET"]),
            Route(CAMINHO, endpoint=_Porta(porta), methods=["POST"]),
        ]

    def _abrir(self) -> LigacaoAberta:
        """A ligação aberta, lembrada por segundos: pedido falso não custa uma ida ao banco."""
        with self._trava:
            agora, mudancas = time.monotonic(), self._cofre.mudancas
            g = self._guardada
            if g is None or g[1] != mudancas or agora - g[0] >= SEGUNDOS_DA_LIGACAO:
                achada: LigacaoAberta | CofreError
                try:
                    achada = self._cofre.abrir()
                except CofreError as erro:
                    achada = erro
                g = self._guardada = (agora, mudancas, achada)
        if isinstance(g[2], LigacaoAberta):
            return g[2]
        raise type(g[2])

    async def verificar(self, request: Request) -> Response:
        """A Meta confere, uma vez, se este endereço é mesmo do dono da ligação."""
        q = request.query_params
        desafio, codigo = q.get("hub.challenge", ""), q.get("hub.verify_token", "")
        try:
            aberta = await anyio.to_thread.run_sync(self._abrir, limiter=self._fila)
        except CredencialIlegivelError:
            _logger.error("webhook: a credencial guardada não abre; é preciso ligar de novo")
            return PlainTextResponse("Tente de novo.", 503)
        except CofreError:
            return _recusar("sem_ligacao")
        except psycopg.Error as erro:
            _logger.error("webhook: banco indisponível (%s)", type(erro).__name__)
            return PlainTextResponse("Tente de novo.", 503)
        certo = hmac.compare_digest(codigo.encode(), aberta.codigo_de_verificacao.encode())
        if q.get("hub.mode") != "subscribe" or not certo:
            return _recusar("verificacao_invalida")
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,200}", desafio):
            return _recusar("verificacao_invalida")
        return PlainTextResponse(desafio, headers={"X-Content-Type-Options": "nosniff"})

    async def receber(self, request: Request) -> Response:
        assinatura = request.headers["x-hub-signature-256"]
        try:
            corpo = await request.body()
        except ClientDisconnect:
            return PlainTextResponse("Demorou demais.", 408)
        try:
            return await anyio.to_thread.run_sync(
                self._guardar, corpo, assinatura, limiter=self._fila
            )
        except CredencialIlegivelError:
            _logger.error("webhook: a credencial guardada não abre; é preciso ligar de novo")
            return PlainTextResponse("Tente de novo.", 503)
        except CofreError:
            return _recusar("sem_ligacao")
        except psycopg.Error as erro:
            _logger.error("webhook: não gravei o aviso (%s)", type(erro).__name__)
            return PlainTextResponse("Tente de novo.", 503)

    def _guardar(self, corpo: bytes, assinatura: str) -> Response:
        aberta = self._abrir()
        if not assinatura_confere(corpo, assinatura, aberta.credencial["segredo_do_app"]):
            # `anotar` vale por contexto e a thread recebe uma cópia dele com a mesma caixa.
            return _recusar("assinatura_invalida")
        try:
            achados = ler_aviso(corpo, aberta.credencial["numero_id"])
        except AvisoInvalidoError:
            _logger.warning("webhook: aviso assinado, mas ilegível; descartado")
            return PlainTextResponse("ok")
        dias = self._cofre.atendimento().dias_de_guarda
        self._conversas.guardar(aberta.ligacao.numero_hash, achados, dias)
        return PlainTextResponse("ok")
