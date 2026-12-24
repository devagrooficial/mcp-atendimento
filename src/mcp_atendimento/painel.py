"""Painel do dono (`/painel`): mostra, ao vivo, se o Claude está conectado e lendo os dados.

Fica no mesmo servidor HTTP do conector. Só o papel `dono` entra.

Proteções:
- Login próprio com e-mail + senha + código do celular (os mesmos do conector). O erro é sempre o
  mesmo ("e-mail, senha ou código incorreto"). 5 falhas em 15 min por e-mail e 20 por origem
  bloqueiam novas tentativas, guardadas no banco como no login do conector (`bloqueio.py`, canal
  `painel`); só 4 conferências de senha ao mesmo tempo.
- Sessão: sorteio de 256 bits num cookie HttpOnly, SameSite=Strict, Secure fora de localhost,
  8 horas (fixas, não renovam). No servidor só fica o hash. Sessões ficam na memória: reiniciar o
  conector derruba todas. A cada pedido a pessoa é conferida de novo (ativa, 2FA ligado, dono).
- CSRF em todo POST: token ligado à sessão (ou ao cookie do formulário de login) por HMAC com
  uma chave sorteada ao ligar o servidor.
- Páginas sem cache, sem iframe, sem Referer e com CSP `default-src 'self'` (sem script ou estilo
  escrito dentro da página, só os arquivos do próprio painel) e `form-action 'self'`.
- Nada que a pessoa digitou entra em log. Os dados mostrados vêm só do log de consultas e do
  cadastro de logins e nunca trazem o resultado das consultas (ver `painel_dados.py`).
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import secrets
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import urlparse

import anyio
import anyio.to_thread
import psycopg
from mcp.server.transport_security import RequestBodyLimitMiddleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route, request_response
from starlette.types import ASGIApp

from mcp_atendimento import marca
from mcp_atendimento import painel_ligacao as telas_ligacao
from mcp_atendimento import painel_paginas as paginas
from mcp_atendimento import painel_pessoas as telas_pessoas
from mcp_atendimento.bloqueio import Bloqueio, Fator
from mcp_atendimento.cofre import MAX_CAMPO, CofreError
from mcp_atendimento.config import Config
from mcp_atendimento.conversas import Achado, Conversas, Esperando
from mcp_atendimento.exportar_log import ExportarError, montar_periodo
from mcp_atendimento.motor import Motor
from mcp_atendimento.numeros import Alcance
from mcp_atendimento.oauth_app import PecasOAuth, origem
from mcp_atendimento.oauth_armazem import hash_valor
from mcp_atendimento.painel_dados import PainelDados, PainelError
from mcp_atendimento.seguranca import RegistroSeguranca
from mcp_atendimento.sistema import ConfigSistema
from mcp_atendimento.totp import TotpError
from mcp_atendimento.usuarios import CAMINHO_ACESSO, PAPEIS, TipoDeLink, Usuario, UsuarioError
from mcp_atendimento.webhook import CAMINHO as CAMINHO_WEBHOOK

_logger = logging.getLogger("mcp_atendimento.painel")

CAMINHO = paginas.CAMINHO
PAPEL_DO_PAINEL = "dono"
HORAS_DA_SESSAO = 8
MAX_SESSOES = 100
MAX_CORPO = 8 * 1024
MAX_CORPO_REGRA = 32 * 1024  # o texto da regra é maior e vai com acentos codificados
MAX_CONFERENCIAS_SIMULTANEAS = 4
_LIMITES = {"csrf": 200, "email": 254, "senha": 256, "codigo": 64}

COOKIE_SESSAO = "painel_sessao"
COOKIE_LOGIN = "painel_login"
MSG_ERRO = "E-mail, senha ou código incorreto."
MSG_BLOQUEIO = "Tentativas demais. Espere alguns minutos e tente de novo."
_LOCAIS = ("127.0.0.1", "localhost", "::1", "[::1]")


@dataclass(frozen=True)
class SessaoPainel:
    usuario_id: int
    expira_em: float
    marca: str  # senha e celular de quando entrou


class SessoesPainel:
    """Sessões na memória. A chave é o hash do cookie: quem lê a memória não ganha o cookie."""

    def __init__(self, relogio: Callable[[], float] = time.time) -> None:
        self._relogio = relogio
        self._sessoes: dict[str, SessaoPainel] = {}

    def criar(self, usuario_id: int, marca: str) -> str:
        agora = self._relogio()
        for chave in [c for c, s in self._sessoes.items() if s.expira_em <= agora]:
            del self._sessoes[chave]
        while len(self._sessoes) >= MAX_SESSOES:
            del self._sessoes[next(iter(self._sessoes))]
        token = secrets.token_urlsafe(32)
        self._sessoes[hash_valor(token)] = SessaoPainel(
            usuario_id, agora + HORAS_DA_SESSAO * 3600, marca
        )
        return token

    def obter(self, token: str) -> SessaoPainel | None:
        if not token or len(token) > 200:
            return None
        chave = hash_valor(token)
        sessao = self._sessoes.get(chave)
        if sessao is None:
            return None
        if sessao.expira_em <= self._relogio():
            del self._sessoes[chave]
            return None
        return sessao

    def encerrar(self, token: str) -> None:
        self._sessoes.pop(hash_valor(token), None)

    def encerrar_da_pessoa(self, usuario_id: int) -> None:
        for chave in [c for c, s in self._sessoes.items() if s.usuario_id == usuario_id]:
            del self._sessoes[chave]


@dataclass(frozen=True)
class Contexto:
    token: str
    usuario: Usuario
    csrf: str


def _limitado(app: ASGIApp, maximo: int = MAX_CORPO) -> ASGIApp:
    return RequestBodyLimitMiddleware(app, maximo)


class PainelDono:
    def __init__(
        self,
        login: PecasOAuth,
        config: Config,
        sistema: ConfigSistema,
        motor: Motor,
        conversas: Conversas,
        relogio: Callable[[], float] = time.time,
    ) -> None:
        self._config = config
        self._motor = motor
        self._cofre = motor.cofre
        self._conversas = conversas
        self._relogio = relogio
        self._cadastro = login.cadastro
        self._dados = PainelDados(config, sistema, login.armazem, relogio)
        self._sistema = sistema
        self._seguranca = RegistroSeguranca(config, relogio)
        self._sessoes = SessoesPainel(relogio)
        self._chave = secrets.token_bytes(32)
        host = urlparse(login.provedor.issuer).hostname or ""
        self._seguro = host not in _LOCAIS
        # Mesmo bloqueio do login do conector, guardado no banco (vale depois de reiniciar).
        self._bloqueio = Bloqueio(config, relogio)
        self._conferencias = anyio.CapacityLimiter(MAX_CONFERENCIAS_SIMULTANEAS)
        self._endereco = login.provedor.issuer
        # Só os papéis que este sistema usa (o cadastro confere de novo).
        self._papeis = tuple(p for p in PAPEIS if p in sistema.papeis)

    # --- peças comuns ---

    @property
    def rotas(self) -> list[Route]:
        post = _limitado
        return [
            Route(CAMINHO, endpoint=self.painel, methods=["GET"]),
            Route(CAMINHO + "/", endpoint=self.painel, methods=["GET"]),
            Route(CAMINHO + "/entrar", endpoint=self.entrar_get, methods=["GET"]),
            Route(
                CAMINHO + "/entrar",
                endpoint=post(request_response(self.entrar_post)),
                methods=["POST"],
            ),
            Route(CAMINHO + "/sair", endpoint=post(request_response(self.sair)), methods=["POST"]),
            Route(CAMINHO + "/dados.json", endpoint=self.dados_json, methods=["GET"]),
            Route(CAMINHO + "/desconectar", endpoint=self.desconectar_get, methods=["GET"]),
            Route(
                CAMINHO + "/desconectar",
                endpoint=post(request_response(self.desconectar_post)),
                methods=["POST"],
            ),
            Route(
                CAMINHO + "/exportar",
                endpoint=post(request_response(self.exportar)),
                methods=["POST"],
            ),
            Route(CAMINHO + "/ligacao", endpoint=self.ligacao_get, methods=["GET"]),
            Route(
                CAMINHO + "/ligacao",
                endpoint=post(request_response(self.ligacao_post)),
                methods=["POST"],
            ),
            Route(CAMINHO + "/atendimento", endpoint=self.atendimento_get, methods=["GET"]),
            Route(
                CAMINHO + "/atendimento",
                endpoint=post(request_response(self.atendimento_post)),
                methods=["POST"],
            ),
            Route(CAMINHO + "/esperando", endpoint=self.esperando_get, methods=["GET"]),
            Route(
                CAMINHO + "/esperando",
                endpoint=post(request_response(self.esperando_post)),
                methods=["POST"],
            ),
            Route(CAMINHO + "/regras", endpoint=self.regras_get, methods=["GET"]),
            Route(
                CAMINHO + "/regras",
                endpoint=post(request_response(self.regras_post), MAX_CORPO_REGRA),
                methods=["POST"],
            ),
            Route(CAMINHO + "/pessoas", endpoint=self.pessoas_get, methods=["GET"]),
            Route(
                CAMINHO + "/pessoas/nova",
                endpoint=post(request_response(self.pessoa_nova)),
                methods=["POST"],
            ),
            Route(CAMINHO + "/pessoas/acao", endpoint=self.pessoa_acao_get, methods=["GET"]),
            Route(
                CAMINHO + "/pessoas/acao",
                endpoint=post(request_response(self.pessoa_acao_post)),
                methods=["POST"],
            ),
            Route(CAMINHO + "/painel.css", endpoint=self.estatico_css, methods=["GET"]),
            Route(CAMINHO + "/painel.js", endpoint=self.estatico_js, methods=["GET"]),
            Route(CAMINHO + "/marca/{nome}", endpoint=marca.servir, methods=["GET"]),
        ]

    def _cabecalhos(self) -> dict[str, str]:
        return {
            "Cache-Control": "no-store",
            "Pragma": "no-cache",
            "Referrer-Policy": "no-referrer",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": paginas.CSP,
        }

    def _html(self, texto: str, status: int = 200) -> HTMLResponse:
        return HTMLResponse(texto, status_code=status, headers=self._cabecalhos())

    def _redirecionar(self, destino: str) -> RedirectResponse:
        return RedirectResponse(destino, status_code=303, headers=self._cabecalhos())

    def _tirar_cookie(self, resposta: Response, nome: str) -> None:
        resposta.delete_cookie(
            nome, path=CAMINHO, httponly=True, samesite="strict", secure=self._seguro
        )

    def _gravar_cookie(
        self, resposta: Response, nome: str, valor: str, segundos: int | None
    ) -> None:
        resposta.set_cookie(
            nome,
            valor,
            max_age=segundos,
            path=CAMINHO,
            httponly=True,
            samesite="strict",
            secure=self._seguro,
        )

    def _assinar(self, rotulo: str, valor: str) -> str:
        return hmac.new(self._chave, f"{rotulo}:{valor}".encode(), hashlib.sha256).hexdigest()

    def _csrf_confere(self, rotulo: str, valor: str, enviado: str) -> bool:
        return (
            bool(valor)
            and bool(enviado)
            and secrets.compare_digest(
                self._assinar(rotulo, valor).encode(), enviado.encode("utf-8")
            )
        )

    def _agora(self) -> datetime:
        return datetime.fromtimestamp(self._relogio(), tz=UTC)

    async def _contexto(self, request: Request, *, json: bool = False) -> Contexto | Response:
        """Quem está logado e é dono; se não, devolve a resposta certa (entrar, 403 ou 401)."""
        token = request.cookies.get(COOKIE_SESSAO, "")
        sessao = self._sessoes.obter(token)

        def sem_login() -> Response:
            if json:
                return JSONResponse({"erro": "sessao"}, status_code=401, headers=self._cabecalhos())
            return self._redirecionar(CAMINHO + "/entrar")

        if sessao is None:
            return sem_login()
        try:
            usuario = await anyio.to_thread.run_sync(self._cadastro.obter, sessao.usuario_id)
            marca = await anyio.to_thread.run_sync(
                self._cadastro.marca_de_acesso, sessao.usuario_id
            )
        except psycopg.Error as erro:
            _logger.error("painel: falha ao conferir a pessoa (%s)", type(erro).__name__)
            return self._html(
                paginas.pagina_mensagem(
                    "Não consegui falar com o banco", "Tente de novo em instantes."
                ),
                503,
            )
        if (
            usuario is None
            or not usuario.ativo
            or not usuario.totp_ativo
            or usuario.sistema != self._config.sistema
            or marca != sessao.marca  # trocou a senha ou o celular: entra de novo
        ):
            self._sessoes.encerrar(token)
            return sem_login()
        if usuario.papel != PAPEL_DO_PAINEL:
            self._sessoes.encerrar(token)
            if json:
                return JSONResponse(
                    {"erro": "proibido"}, status_code=403, headers=self._cabecalhos()
                )
            return self._html(paginas.pagina_proibido(), 403)
        return Contexto(token, usuario, self._assinar("sessao", token))

    async def _formulario(self, request: Request, maximo: int = 300) -> dict[str, str] | None:
        form = await request.form()
        valores: dict[str, str] = {}
        for nome, valor in form.items():
            if not isinstance(valor, str) or len(valor) > maximo:
                return None
            valores[nome] = valor
        return valores

    # --- login ---

    async def entrar_get(self, request: Request) -> Response:
        if self._sessoes.obter(request.cookies.get(COOKIE_SESSAO, "")) is not None:
            return self._redirecionar(CAMINHO)
        return self._tela_de_login()

    def _tela_de_login(self, *, email: str = "", erro: str = "", status: int = 200) -> Response:
        cookie = secrets.token_urlsafe(32)
        resposta = self._html(
            paginas.pagina_login(self._assinar("login", cookie), email=email, erro=erro), status
        )
        self._gravar_cookie(resposta, COOKIE_LOGIN, cookie, 600)
        return resposta

    async def entrar_post(self, request: Request) -> Response:
        form = await request.form()
        campos: dict[str, str] = {}
        for nome, limite in _LIMITES.items():
            valor = form.get(nome, "")
            if not isinstance(valor, str) or len(valor) > limite:
                return self._html(
                    paginas.pagina_mensagem("Pedido inválido", "Abra a página de novo."), 400
                )
            campos[nome] = valor
        cookie = request.cookies.get(COOKIE_LOGIN, "")
        if not self._csrf_confere("login", cookie, campos["csrf"]):
            return self._html(
                paginas.pagina_mensagem(
                    "A página expirou", "Abra o painel de novo e tente outra vez."
                ),
                403,
            )

        email = campos["email"]
        quem = origem(request)
        try:
            situacao = await anyio.to_thread.run_sync(
                self._bloqueio.verificar, email, quem, "painel"
            )
        except psycopg.Error as erro:
            _logger.error("painel: bloqueio sem banco (%s)", type(erro).__name__)
            return self._html(
                paginas.pagina_mensagem(
                    "Não consegui falar com o banco", "Tente de novo em instantes."
                ),
                503,
            )
        if situacao.bloqueado:
            _logger.warning("painel: login bloqueado por tentativas demais")
            bloqueada = self._tela_de_login(email=email, erro=MSG_BLOQUEIO, status=429)
            bloqueada.headers["Retry-After"] = str(situacao.espere_segundos)
            return bloqueada

        try:
            usuario, conhecido, fator = await anyio.to_thread.run_sync(
                self._conferir,
                campos["email"],
                campos["senha"],
                campos["codigo"],
                limiter=self._conferencias,
            )
        except TotpError:
            _logger.error("painel: chave do 2FA ausente ou inválida")
            return self._html(
                paginas.pagina_mensagem(
                    "Servidor sem configuração",
                    "O servidor não está pronto para o login. Avise quem cuida dele.",
                ),
                500,
            )
        except psycopg.Error as erro:
            _logger.error("painel: falha no banco durante o login (%s)", type(erro).__name__)
            return self._html(
                paginas.pagina_mensagem(
                    "Não consegui falar com o banco", "Tente de novo em instantes."
                ),
                503,
            )
        if usuario is None:
            _logger.warning("painel: login recusado")
            try:
                await anyio.to_thread.run_sync(
                    self._bloqueio.registrar_falha, email, quem, "painel", fator, conhecido
                )
            except psycopg.Error as erro:
                _logger.error("painel: falha de login não registrada (%s)", type(erro).__name__)
            return self._tela_de_login(email=email, erro=MSG_ERRO, status=401)

        try:
            await anyio.to_thread.run_sync(
                self._bloqueio.registrar_entrada, email, quem, "painel", usuario.id
            )
        except psycopg.Error as erro:
            _logger.error("painel: entrada não registrada (%s)", type(erro).__name__)
        if usuario.papel != PAPEL_DO_PAINEL or usuario.sistema != self._config.sistema:
            _logger.warning("painel: pessoa %s sem o papel de dono", usuario.id)
            proibido = self._html(paginas.pagina_proibido(), 403)
            self._tirar_cookie(proibido, COOKIE_LOGIN)
            return proibido
        try:
            marca = await anyio.to_thread.run_sync(self._cadastro.marca_de_acesso, usuario.id)
        except psycopg.Error as erro:
            return self._sem_banco(erro)
        token = self._sessoes.criar(usuario.id, marca)
        _logger.info("painel: login concluído para a pessoa %s", usuario.id)
        resposta = self._redirecionar(CAMINHO)
        self._gravar_cookie(resposta, COOKIE_SESSAO, token, HORAS_DA_SESSAO * 3600)
        self._tirar_cookie(resposta, COOKIE_LOGIN)
        return resposta

    def _conferir(
        self, email: str, senha: str, codigo: str
    ) -> tuple[Usuario | None, int | None, Fator]:
        """Senha primeiro; o código só é olhado se a senha estiver certa.

        Devolve (pessoa que entrou, pessoa cadastrada que errou, o que errou)."""
        usuario = self._cadastro.verificar_senha(email, senha)
        if usuario is None:
            return None, None, "senha"
        if not self._cadastro.verificar_segundo_fator(usuario.id, codigo):
            return None, usuario.id, "segundo_fator"
        return usuario, usuario.id, "segundo_fator"

    async def sair(self, request: Request) -> Response:
        token = request.cookies.get(COOKIE_SESSAO, "")
        sessao = self._sessoes.obter(token)
        formulario = await self._formulario(request)
        if sessao is None or formulario is None:
            return self._redirecionar(CAMINHO + "/entrar")
        if not self._csrf_confere("sessao", token, formulario.get("csrf", "")):
            return self._html(
                paginas.pagina_mensagem("A página expirou", "Abra o painel de novo."), 403
            )
        self._sessoes.encerrar(token)
        resposta = self._redirecionar(CAMINHO + "/entrar")
        self._tirar_cookie(resposta, COOKIE_SESSAO)
        return resposta

    # --- painel ---

    async def painel(self, request: Request) -> Response:
        contexto = await self._contexto(request)
        if isinstance(contexto, Response):
            return contexto
        try:
            ligacao = await anyio.to_thread.run_sync(self._cofre.ligacao)
            visao = await anyio.to_thread.run_sync(self._dados.visao)
        except (psycopg.Error, OSError) as erro:
            _logger.error("painel: falha ao ler os dados (%s)", type(erro).__name__)
            return self._html(
                paginas.pagina_mensagem(
                    "Não consegui ler os dados", "O banco não respondeu. Tente de novo."
                ),
                503,
            )
        texto = paginas.pagina_painel(
            visao,
            email=contexto.usuario.email,
            sistema=self._config.sistema,
            csrf=contexto.csrf,
            agora=self._agora(),
            ligacao="" if ligacao is None else self._cofre.tipos[ligacao.tipo].nome,
        )
        return self._html(texto)

    async def dados_json(self, request: Request) -> Response:
        contexto = await self._contexto(request, json=True)
        if isinstance(contexto, Response):
            return contexto
        try:
            visao = await anyio.to_thread.run_sync(lambda: self._dados.visao(serie=False))
        except (psycopg.Error, OSError) as erro:
            _logger.error("painel: falha ao ler os dados (%s)", type(erro).__name__)
            return JSONResponse({"erro": "banco"}, status_code=503, headers=self._cabecalhos())
        corpo = paginas.json_ao_vivo(visao, self._agora())
        return Response(
            corpo,
            media_type="application/json; charset=utf-8",
            headers=self._cabecalhos(),
        )

    # --- desconectar ---

    async def desconectar_get(self, request: Request) -> Response:
        contexto = await self._contexto(request)
        if isinstance(contexto, Response):
            return contexto
        client_id = request.query_params.get("app", "")[:200]
        try:
            apps = await anyio.to_thread.run_sync(self._dados.aplicativos)
        except psycopg.Error as erro:
            _logger.error("painel: falha ao listar aplicativos (%s)", type(erro).__name__)
            return self._html(
                paginas.pagina_mensagem("Não consegui ler os dados", "Tente de novo."), 503
            )
        achado = next((a for a in apps if a.client_id == client_id), None)
        if achado is None:
            return self._html(
                paginas.pagina_mensagem(
                    "Aplicativo não encontrado", "Esse aplicativo já não está conectado."
                ),
                404,
            )
        return self._html(paginas.pagina_confirmar_desconexao(achado, contexto.csrf))

    async def desconectar_post(self, request: Request) -> Response:
        contexto = await self._contexto(request)
        if isinstance(contexto, Response):
            return contexto
        formulario = await self._formulario(request)
        if formulario is None or not self._csrf_confere(
            "sessao", contexto.token, formulario.get("csrf", "")
        ):
            return self._html(
                paginas.pagina_mensagem("A página expirou", "Abra o painel de novo."), 403
            )
        client_id = formulario.get("app", "")[:200]
        try:
            total = await anyio.to_thread.run_sync(self._dados.desconectar, client_id)
        except psycopg.Error as erro:
            _logger.error("painel: falha ao desconectar (%s)", type(erro).__name__)
            return self._html(
                paginas.pagina_mensagem(
                    "Não consegui desconectar", "O banco não respondeu. Tente de novo."
                ),
                503,
            )
        _logger.info(
            "painel: pessoa %s desconectou um aplicativo (%s logins)", contexto.usuario.id, total
        )
        if total == 0:
            return self._html(
                paginas.pagina_mensagem(
                    "Nada para desconectar", "Esse aplicativo já não estava conectado."
                )
            )
        return self._html(
            paginas.pagina_mensagem(
                "Aplicativo desconectado",
                "Ele não consegue mais ler os dados. Para voltar, precisa entrar de novo.",
            )
        )

    # --- ligação com o WhatsApp ---

    async def _registrar_config(self, contexto: Contexto, resumo: str, request: Request) -> None:
        try:
            await anyio.to_thread.run_sync(
                self._seguranca.registrar_config, contexto.usuario.id, resumo, origem(request)
            )
        except (psycopg.Error, ValueError) as erro:
            _logger.error("painel: mudança salva sem registro (%s)", type(erro).__name__)

    async def _tela_ligacao(
        self, contexto: Contexto, *, erro: str = "", feito: str = "", status: int = 200
    ) -> Response:
        ligacao = await anyio.to_thread.run_sync(self._cofre.ligacao)
        codigo = ""
        if ligacao is not None:
            try:
                aberta = await anyio.to_thread.run_sync(self._cofre.abrir)
                codigo = aberta.codigo_de_verificacao
            except CofreError as problema:
                erro = erro or str(problema)
        return self._html(
            telas_ligacao.pagina_ligacao(
                ligacao,
                self._cofre.tipos,
                sistema=self._config.sistema,
                email=contexto.usuario.email,
                csrf=contexto.csrf,
                endereco=self._endereco + CAMINHO_WEBHOOK,
                codigo=codigo,
                erro=erro,
                feito=feito,
            ),
            status,
        )

    async def ligacao_get(self, request: Request) -> Response:
        contexto = await self._contexto(request)
        if isinstance(contexto, Response):
            return contexto
        try:
            return await self._tela_ligacao(
                contexto, feito=request.query_params.get("feito", "")[:20]
            )
        except psycopg.Error as erro:
            return self._sem_banco(erro)

    async def ligacao_post(self, request: Request) -> Response:
        pedido = await self._pedido_com_csrf(request, maximo=MAX_CAMPO)
        if isinstance(pedido, Response):
            return pedido
        contexto, formulario = pedido
        acao = formulario.get("acao", "")
        codigo = formulario.get("tipo", "")[:40]
        if acao not in ("ligar", "desligar"):
            return self._html(
                paginas.pagina_mensagem("Pedido inválido", "Abra a ligação de novo."), 400
            )
        try:
            erro = await self._codigo_do_dono(contexto, formulario.get("codigo", ""), request)
            if erro:
                return await self._tela_ligacao(contexto, erro=erro, status=401)
            if acao == "desligar":
                await anyio.to_thread.run_sync(self._cofre.desligar)
                resumo = "ligacao:desligar"
            else:
                prefixo = f"{codigo}__"
                campos = {
                    n.removeprefix(prefixo): v
                    for n, v in formulario.items()
                    if n.startswith(prefixo)
                }
                try:
                    await anyio.to_thread.run_sync(
                        self._cofre.ligar, codigo, campos, contexto.usuario.id
                    )
                except CofreError as problema:
                    return await self._tela_ligacao(contexto, erro=str(problema), status=400)
                resumo = f"ligacao:ligar:{codigo}"
        except TotpError:
            return self._sem_chave()
        except psycopg.Error as problema:
            return self._sem_banco(problema)
        await self._registrar_config(contexto, resumo, request)
        _logger.info("painel: pessoa %s mudou a ligação com o WhatsApp", contexto.usuario.id)
        return self._redirecionar(f"{CAMINHO}/ligacao?feito={acao}")

    # --- horário e prazo de guarda ---

    async def _tela_atendimento(
        self,
        contexto: Contexto,
        *,
        erro: str = "",
        feito: str = "",
        valores: dict[str, str] | None = None,
        status: int = 200,
    ) -> Response:
        atual = await anyio.to_thread.run_sync(self._cofre.atendimento)
        return self._html(
            telas_ligacao.pagina_atendimento(
                atual,
                sistema=self._config.sistema,
                email=contexto.usuario.email,
                csrf=contexto.csrf,
                erro=erro,
                feito=feito,
                valores=valores,
            ),
            status,
        )

    async def atendimento_get(self, request: Request) -> Response:
        contexto = await self._contexto(request)
        if isinstance(contexto, Response):
            return contexto
        try:
            return await self._tela_atendimento(
                contexto, feito=request.query_params.get("feito", "")[:20]
            )
        except psycopg.Error as erro:
            return self._sem_banco(erro)

    async def atendimento_post(self, request: Request) -> Response:
        pedido = await self._pedido_com_csrf(request)
        if isinstance(pedido, Response):
            return pedido
        contexto, formulario = pedido
        dias = [n for n in range(7) if formulario.get(f"dia_{n}") == "1"]
        guarda, abre, fecha = (formulario.get(c, "") for c in ("guarda", "abre", "fecha"))
        try:
            erro = await self._codigo_do_dono(contexto, formulario.get("codigo", ""), request)
            if erro:
                return await self._tela_atendimento(
                    contexto, erro=erro, valores=formulario, status=401
                )
            try:
                novo = await anyio.to_thread.run_sync(
                    self._cofre.salvar_atendimento, guarda, dias, abre, fecha, contexto.usuario.id
                )
            except CofreError as problema:
                return await self._tela_atendimento(
                    contexto, erro=str(problema), valores=formulario, status=400
                )
        except TotpError:
            return self._sem_chave()
        except psycopg.Error as problema:
            return self._sem_banco(problema)
        self._motor.esquecer()
        try:
            await anyio.to_thread.run_sync(self._conversas.limpar, novo.dias_de_guarda)
        except psycopg.Error as problema:
            # O prazo novo já vale nas leituras; a limpeza de hora em hora termina o serviço.
            _logger.error("painel: a limpeza não terminou (%s)", type(problema).__name__)
        await self._registrar_config(contexto, f"atendimento:guarda:{novo.dias_de_guarda}", request)
        return self._redirecionar(f"{CAMINHO}/atendimento?feito=horario")

    # --- quem está esperando ---

    async def _tela_esperando(
        self,
        contexto: Contexto,
        *,
        erro: str = "",
        feito: str = "",
        achados: Sequence[Achado] = (),
        havia_mais: bool = False,
        status: int = 200,
    ) -> Response:
        def ler() -> tuple[list[Esperando], int, Alcance | None]:
            ligacao = self._cofre.ligacao()
            if ligacao is None:
                return [], 0, None
            dias = self._cofre.atendimento().dias_de_guarda
            return self._conversas.esperando(ligacao.numero_hash, dias)

        lista, total, alcance = await anyio.to_thread.run_sync(ler)
        return self._html(
            telas_ligacao.pagina_esperando(
                lista,
                total,
                alcance,
                agora=self._agora(),
                sistema=self._config.sistema,
                email=contexto.usuario.email,
                csrf=contexto.csrf,
                erro=erro,
                feito=feito,
                achados=achados,
                havia_mais=havia_mais,
            ),
            status,
        )

    async def esperando_get(self, request: Request) -> Response:
        contexto = await self._contexto(request)
        if isinstance(contexto, Response):
            return contexto
        try:
            return await self._tela_esperando(
                contexto, feito=request.query_params.get("feito", "")[:20]
            )
        except psycopg.Error as erro:
            return self._sem_banco(erro)

    async def esperando_post(self, request: Request) -> Response:
        """Procura e, depois de o dono escolher a pessoa, apaga o contato a pedido dela (LGPD)."""
        pedido = await self._pedido_com_csrf(request)
        if isinstance(pedido, Response):
            return pedido
        contexto, formulario = pedido
        acao, contato = formulario.get("acao", ""), self._numero(formulario.get("contato", ""))
        if acao not in ("procurar", "apagar") or (acao == "apagar" and contato is None):
            return self._html(
                paginas.pagina_mensagem("Pedido inválido", "Abra a lista de novo."), 400
            )
        try:
            if contato is None or acao == "procurar":
                achados, havia_mais = await anyio.to_thread.run_sync(
                    self._conversas.procurar, formulario.get("quem", "")[:80]
                )
                if achados:
                    return await self._tela_esperando(
                        contexto, achados=achados, havia_mais=havia_mais
                    )
                return await self._tela_esperando(
                    contexto,
                    erro="Não achei esse contato. Confira o telefone com DDD ou tente o nome.",
                    status=404,
                )
            erro = await self._codigo_do_dono(contexto, formulario.get("codigo", ""), request)
            if erro:
                achados, _ = await anyio.to_thread.run_sync(
                    self._conversas.procurar, f"Cliente {contato}"
                )
                return await self._tela_esperando(contexto, erro=erro, achados=achados, status=401)
            if not await anyio.to_thread.run_sync(self._conversas.apagar_contato, contato):
                return await self._tela_esperando(
                    contexto, erro="Esse contato já não está guardado.", status=404
                )
        except TotpError:
            return self._sem_chave()
        except psycopg.Error as problema:
            return self._sem_banco(problema)
        self._motor.esquecer()
        await self._registrar_config(contexto, "contato:apagar", request)
        return self._redirecionar(f"{CAMINHO}/esperando?feito=apagar")

    # --- regras da empresa ---

    async def _tela_regras(
        self,
        contexto: Contexto,
        *,
        editar: int | None = None,
        erro: str = "",
        feito: str = "",
        valores: dict[str, str] | None = None,
        status: int = 200,
    ) -> Response:
        regras = await anyio.to_thread.run_sync(self._cofre.regras)
        return self._html(
            telas_ligacao.pagina_regras(
                regras,
                sistema=self._config.sistema,
                email=contexto.usuario.email,
                csrf=contexto.csrf,
                editar=editar,
                erro=erro,
                feito=feito,
                valores=valores,
            ),
            status,
        )

    @staticmethod
    def _numero(bruto: str) -> int | None:
        return int(bruto) if bruto.isascii() and bruto.isdigit() and len(bruto) <= 12 else None

    async def regras_get(self, request: Request) -> Response:
        contexto = await self._contexto(request)
        if isinstance(contexto, Response):
            return contexto
        try:
            return await self._tela_regras(
                contexto,
                editar=self._numero(request.query_params.get("editar", "")),
                feito=request.query_params.get("feito", "")[:20],
            )
        except psycopg.Error as erro:
            return self._sem_banco(erro)

    async def regras_post(self, request: Request) -> Response:
        pedido = await self._pedido_com_csrf(request, maximo=8000)
        if isinstance(pedido, Response):
            return pedido
        contexto, formulario = pedido
        acao, bruto = formulario.get("acao", ""), formulario.get("id", "")
        ident = self._numero(bruto)
        if acao not in ("salvar", "retirar") or (ident is None and (bruto or acao == "retirar")):
            return self._html(
                paginas.pagina_mensagem("Pedido inválido", "Abra as regras de novo."), 400
            )
        valores = {c: formulario.get(c, "") for c in ("titulo", "texto")}
        eu = contexto.usuario.id
        try:
            try:
                if acao == "retirar" and ident is not None:
                    await anyio.to_thread.run_sync(self._cofre.retirar_regra, ident, eu)
                else:
                    await anyio.to_thread.run_sync(
                        self._cofre.salvar_regra, ident, valores["titulo"], valores["texto"], eu
                    )
            except CofreError as problema:
                return await self._tela_regras(
                    contexto, editar=ident, erro=str(problema), valores=valores, status=400
                )
        except psycopg.Error as problema:
            return self._sem_banco(problema)
        await self._registrar_config(contexto, f"regra:{acao}", request)
        return self._redirecionar(f"{CAMINHO}/regras?feito={acao}")

    # --- pessoas (quem tem acesso) ---

    async def _codigo_do_dono(self, contexto: Contexto, codigo: str, request: Request) -> str:
        """Confere o código do celular de quem está no painel. Devolve "" se bateu, ou o erro.

        Código errado conta nos freios do login: ninguém fica chutando código por aqui."""
        email, quem = contexto.usuario.email, origem(request)
        situacao = await anyio.to_thread.run_sync(self._bloqueio.verificar, email, quem, "painel")
        if situacao.bloqueado:
            return MSG_BLOQUEIO
        certo = await anyio.to_thread.run_sync(
            self._cadastro.verificar_segundo_fator,
            contexto.usuario.id,
            codigo[:64],
            limiter=self._conferencias,
        )
        if certo:
            return ""
        _logger.warning("painel: código errado numa ação do painel")
        await anyio.to_thread.run_sync(
            self._bloqueio.registrar_falha,
            email,
            quem,
            "painel",
            "segundo_fator",
            contexto.usuario.id,
        )
        return "Código incorreto. Confira no app de códigos e espere o próximo se já usou este."

    async def _registrar_pessoa(
        self, tipo: str, alvo: Usuario, resumo: str, request: Request
    ) -> None:
        try:
            await anyio.to_thread.run_sync(
                self._seguranca.registrar_pessoa, tipo, alvo.id, resumo, "painel", origem(request)
            )
        except (psycopg.Error, ValueError) as erro:
            _logger.error("painel: mudança de pessoa sem registro (%s)", type(erro).__name__)

    async def _tela_pessoas(
        self,
        contexto: Contexto,
        *,
        busca: str = "",
        feito: str = "",
        erro: str = "",
        valores: dict[str, str] | None = None,
        status: int = 200,
    ) -> Response:
        pessoas = await anyio.to_thread.run_sync(
            self._cadastro.listar_do_sistema, self._config.sistema
        )
        return self._html(
            telas_pessoas.pagina_pessoas(
                pessoas,
                eu=contexto.usuario.id,
                papeis=self._papeis,
                sistema=self._config.sistema,
                email=contexto.usuario.email,
                csrf=contexto.csrf,
                busca=busca,
                feito=feito,
                erro=erro,
                valores=valores,
            ),
            status,
        )

    def _sem_banco(self, erro: Exception) -> Response:
        _logger.error("painel: falha no banco (%s)", type(erro).__name__)
        return self._html(
            paginas.pagina_mensagem(
                "Não consegui falar com o banco", "Tente de novo em instantes."
            ),
            503,
        )

    def _sem_chave(self) -> Response:
        _logger.error("painel: chave do 2FA ausente ou inválida")
        return self._html(
            paginas.pagina_mensagem(
                "Servidor sem configuração",
                "O servidor não está pronto para conferir o código. Avise quem cuida dele.",
            ),
            500,
        )

    async def pessoas_get(self, request: Request) -> Response:
        contexto = await self._contexto(request)
        if isinstance(contexto, Response):
            return contexto
        try:
            return await self._tela_pessoas(
                contexto,
                busca=request.query_params.get("busca", "")[:100],
                feito=request.query_params.get("feito", "")[:20],
            )
        except psycopg.Error as erro:
            return self._sem_banco(erro)

    async def _pedido_com_csrf(
        self, request: Request, maximo: int = 300
    ) -> tuple[Contexto, dict[str, str]] | Response:
        contexto = await self._contexto(request)
        if isinstance(contexto, Response):
            return contexto
        formulario = await self._formulario(request, maximo)
        if formulario is None or not self._csrf_confere(
            "sessao", contexto.token, formulario.get("csrf", "")
        ):
            return self._html(
                paginas.pagina_mensagem("A página expirou", "Abra o painel de novo."), 403
            )
        return contexto, formulario

    def _link(self, token: str) -> str:
        return f"{self._endereco}{CAMINHO_ACESSO}?t={token}"

    async def pessoa_nova(self, request: Request) -> Response:
        pedido = await self._pedido_com_csrf(request)
        if isinstance(pedido, Response):
            return pedido
        contexto, formulario = pedido
        valores = {c: formulario.get(c, "").strip() for c in ("nome", "email", "papel")}
        try:
            if valores["papel"] not in self._papeis:
                return await self._tela_pessoas(
                    contexto, erro="Escolha um papel da lista.", valores=valores, status=400
                )
            erro = await self._codigo_do_dono(contexto, formulario.get("codigo", ""), request)
            if erro:
                return await self._tela_pessoas(contexto, erro=erro, valores=valores, status=401)
            try:
                pessoa = await anyio.to_thread.run_sync(
                    self._cadastro.criar_sem_senha,
                    valores["email"],
                    valores["nome"],
                    valores["papel"],
                    self._config.sistema,
                )
            except UsuarioError as problema:
                return await self._tela_pessoas(
                    contexto, erro=str(problema), valores=valores, status=400
                )
            token, tipo = await anyio.to_thread.run_sync(
                self._cadastro.criar_link,
                pessoa.id,
                "primeiro_acesso",
                self._config.sistema,
                contexto.usuario.id,
            )
        except TotpError:
            return self._sem_chave()
        except psycopg.Error as problema:
            return self._sem_banco(problema)
        await self._registrar_pessoa(
            "pessoa_criada", pessoa, f"{pessoa.papel}:por:{contexto.usuario.id}", request
        )
        _logger.info("painel: pessoa %s cadastrou a pessoa %s", contexto.usuario.id, pessoa.id)
        return self._html(telas_pessoas.pagina_link(pessoa, self._link(token), tipo, nova=True))

    async def _alvo(self, bruto: str) -> Usuario | None:
        if not bruto.isascii() or not bruto.isdigit() or len(bruto) > 12:
            return None
        pessoa = await anyio.to_thread.run_sync(self._cadastro.obter, int(bruto))
        if pessoa is None or pessoa.sistema != self._config.sistema:
            return None  # pessoa de outro sistema não existe para este painel
        return pessoa

    def _nao_achei(self) -> Response:
        return self._html(
            paginas.pagina_mensagem("Pessoa não encontrada", "Abra Pessoas de novo."), 404
        )

    async def pessoa_acao_get(self, request: Request) -> Response:
        contexto = await self._contexto(request)
        if isinstance(contexto, Response):
            return contexto
        acao = request.query_params.get("acao", "")[:20]
        try:
            pessoa = await self._alvo(request.query_params.get("id", "")[:20])
        except psycopg.Error as erro:
            return self._sem_banco(erro)
        if pessoa is None or acao not in telas_pessoas.ACOES:
            return self._nao_achei()
        return self._html(
            telas_pessoas.pagina_confirmar(
                pessoa,
                acao,
                contexto.csrf,
                sistema=self._config.sistema,
                email=contexto.usuario.email,
            )
        )

    async def pessoa_acao_post(self, request: Request) -> Response:
        pedido = await self._pedido_com_csrf(request)
        if isinstance(pedido, Response):
            return pedido
        contexto, formulario = pedido
        acao = formulario.get("acao", "")[:20]
        eu = contexto.usuario.id

        def confirmar_de_novo(pessoa: Usuario, erro: str, status: int) -> Response:
            return self._html(
                telas_pessoas.pagina_confirmar(
                    pessoa,
                    acao,
                    contexto.csrf,
                    sistema=self._config.sistema,
                    email=contexto.usuario.email,
                    erro=erro,
                ),
                status,
            )

        try:
            pessoa = await self._alvo(formulario.get("id", "")[:20])
            if pessoa is None or acao not in telas_pessoas.ACOES:
                return self._nao_achei()
            erro = await self._codigo_do_dono(contexto, formulario.get("codigo", ""), request)
            if erro:
                return confirmar_de_novo(pessoa, erro, 401)
            try:
                if acao in ("senha", "totp"):
                    pedido_de: TipoDeLink = "senha" if acao == "senha" else "totp"
                    token, tipo = await anyio.to_thread.run_sync(
                        self._cadastro.criar_link, pessoa.id, pedido_de, self._config.sistema, eu
                    )
                    await self._registrar_pessoa(
                        "pessoa_alterada", pessoa, f"link_{tipo}:por:{eu}", request
                    )
                    _logger.info("painel: pessoa %s gerou um link para a pessoa %s", eu, pessoa.id)
                    return self._html(telas_pessoas.pagina_link(pessoa, self._link(token), tipo))
                await anyio.to_thread.run_sync(
                    self._cadastro.mudar_ativo,
                    pessoa.id,
                    self._config.sistema,
                    acao == "reativar",
                    eu,
                )
            except UsuarioError as problema:
                return confirmar_de_novo(pessoa, str(problema), 400)
        except TotpError:
            return self._sem_chave()
        except psycopg.Error as problema:
            return self._sem_banco(problema)
        if acao == "desativar":
            self._sessoes.encerrar_da_pessoa(pessoa.id)
        await self._registrar_pessoa("pessoa_alterada", pessoa, f"{acao}:por:{eu}", request)
        _logger.info("painel: pessoa %s fez '%s' na pessoa %s", eu, acao, pessoa.id)
        return self._redirecionar(f"{CAMINHO}/pessoas?feito={acao}")

    # --- exportar CSV (o mesmo do comando `log exportar`) ---

    async def exportar(self, request: Request) -> Response:
        contexto = await self._contexto(request)
        if isinstance(contexto, Response):
            return contexto
        formulario = await self._formulario(request)
        if formulario is None or not self._csrf_confere(
            "sessao", contexto.token, formulario.get("csrf", "")
        ):
            return self._html(
                paginas.pagina_mensagem("A página expirou", "Abra o painel de novo."), 403
            )
        try:
            periodo = montar_periodo(formulario.get("de", ""), formulario.get("ate", ""))
            texto = await anyio.to_thread.run_sync(self._dados.csv_do_periodo, periodo)
        except (ExportarError, PainelError) as erro:
            return self._html(paginas.pagina_mensagem("Não deu para exportar", str(erro)), 400)
        except psycopg.Error as erro:
            _logger.error("painel: falha ao exportar (%s)", type(erro).__name__)
            return self._html(
                paginas.pagina_mensagem(
                    "Não deu para exportar", "O banco não respondeu. Tente de novo."
                ),
                503,
            )
        nome = f"log-consultas_{periodo.de}_{periodo.ate}.csv"
        _logger.info("painel: pessoa %s exportou o log", contexto.usuario.id)
        cabecalhos = self._cabecalhos()
        cabecalhos["Content-Disposition"] = f'attachment; filename="{nome}"'
        return Response(texto, media_type="text/csv; charset=utf-8", headers=cabecalhos)

    # --- arquivos do próprio painel ---

    async def estatico_css(self, request: Request) -> Response:
        return Response(
            paginas.ler_estatico("painel.css"),
            media_type="text/css; charset=utf-8",
            headers={**self._cabecalhos(), "Cache-Control": "no-cache"},
        )

    async def estatico_js(self, request: Request) -> Response:
        return Response(
            paginas.ler_estatico("painel.js"),
            media_type="text/javascript; charset=utf-8",
            headers={**self._cabecalhos(), "Cache-Control": "no-cache"},
        )


def montar_painel(
    login: PecasOAuth,
    config: Config,
    sistema: ConfigSistema,
    motor: Motor,
    conversas: Conversas,
    relogio: Callable[[], float] = time.time,
) -> list[Route]:
    return PainelDono(login, config, sistema, motor, conversas, relogio).rotas
