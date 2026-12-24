"""Links que o dono entrega (`/acesso`) e troca de senha pela própria pessoa (`/conta/senha`).

`/acesso?t=<link>` serve para três coisas, conforme o link:
- primeiro acesso: a pessoa cria a própria senha e liga o código do celular (QR code);
- nova senha: vale só junto com o código do celular (ou um código de recuperação);
- novo código do celular: vale só junto com a senha atual.

Proteções:
- O link é um sorteio de 256 bits; no banco fica só o hash. Vale 30 minutos, uma vez, e morre
  depois de 3 erros (senha ou código) ou quando o dono gera outro.
- Abrir o link (GET) nunca muda nada: leitores de prévia de mensagem não gastam nem estragam o link.
- CSRF em todo POST (cookie SameSite=Strict + HMAC), páginas sem cache, sem iframe e sem Referer
  (o link não vaza para outro site), CSP igual à do painel.
- Na troca de senha valem os freios do login, guardados no banco (canal `conta`), e a resposta é
  sempre a mesma, exista a pessoa ou não.
- Nada do que a pessoa digitou entra em log. O log de segurança guarda só o tipo e quem.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import secrets
import time
from collections.abc import Callable
from urllib.parse import urlparse

import anyio
import anyio.to_thread
import psycopg
from mcp.server.transport_security import RequestBodyLimitMiddleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, Response
from starlette.routing import Route, request_response
from starlette.types import ASGIApp

from mcp_atendimento import acesso_paginas as paginas
from mcp_atendimento import painel_paginas
from mcp_atendimento.bloqueio import Bloqueio, Fator
from mcp_atendimento.config import Config
from mcp_atendimento.oauth_app import origem
from mcp_atendimento.seguranca import RegistroSeguranca
from mcp_atendimento.totp import TotpError
from mcp_atendimento.usuarios import PAPEL_DONO, CadastroUsuarios, Link, Usuario, UsuarioError

_logger = logging.getLogger("mcp_atendimento.acesso")

MAX_CORPO = 8 * 1024
MAX_CONFERENCIAS_SIMULTANEAS = 4
COOKIE = "acesso_form"
COOKIE_SENHA = "conta_form"
MSG_ERRO = "E-mail, senha ou código incorreto."
MSG_BLOQUEIO = "Tentativas demais. Espere alguns minutos e tente de novo."
MSG_DIFERENTES = "As duas senhas são diferentes."
MSG_CODIGO = "Esse código não bateu. Confira a hora do celular e tente de novo."
_LIMITES = {
    "csrf": 200,
    "t": 200,
    "acao": 20,
    "email": 254,
    "senha": 256,
    "senha2": 256,
    "atual": 256,
    "codigo": 64,
}
_LOCAIS = ("127.0.0.1", "localhost", "::1", "[::1]")


def _passe(request: Request) -> str:
    """O cookie do formulário (HttpOnly, SameSite=Strict) prende a etapa do QR code ao navegador
    que criou ou provou a senha: quem só tem o link não vê nem refaz o código do celular."""
    return request.cookies.get(COOKIE, "")[:200]


def _limitado(app: ASGIApp) -> ASGIApp:
    return RequestBodyLimitMiddleware(app, MAX_CORPO)


class PaginasAcesso:
    def __init__(
        self,
        cadastro: CadastroUsuarios,
        config: Config,
        endereco: str,
        relogio: Callable[[], float] = time.time,
    ) -> None:
        self._cadastro = cadastro
        self._config = config
        self._seguranca = RegistroSeguranca(config, relogio)
        self._bloqueio = Bloqueio(config, relogio)
        self._chave = secrets.token_bytes(32)
        self._seguro = (urlparse(endereco).hostname or "") not in _LOCAIS
        self._conferencias = anyio.CapacityLimiter(MAX_CONFERENCIAS_SIMULTANEAS)

    @property
    def rotas(self) -> list[Route]:
        return [
            Route(paginas.CAMINHO, endpoint=self.link_get, methods=["GET"]),
            Route(
                paginas.CAMINHO,
                endpoint=_limitado(request_response(self.link_post)),
                methods=["POST"],
            ),
            Route(paginas.CAMINHO_SENHA, endpoint=self.senha_get, methods=["GET"]),
            Route(
                paginas.CAMINHO_SENHA,
                endpoint=_limitado(request_response(self.senha_post)),
                methods=["POST"],
            ),
        ]

    # --- peças comuns ---

    def _html(self, texto: str, status: int = 200) -> HTMLResponse:
        return HTMLResponse(
            texto,
            status_code=status,
            headers={
                "Cache-Control": "no-store",
                "Pragma": "no-cache",
                "Referrer-Policy": "no-referrer",
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": painel_paginas.CSP,
            },
        )

    def _assinar(self, rotulo: str, valor: str) -> str:
        return hmac.new(self._chave, f"{rotulo}:{valor}".encode(), hashlib.sha256).hexdigest()

    def _com_csrf(
        self,
        request: Request,
        cookie: str,
        caminho: str,
        montar: Callable[[str], str],
        status: int = 200,
    ) -> Response:
        """Monta a página com um CSRF ligado ao cookie do formulário (cria o cookie se faltar)."""
        valor = request.cookies.get(cookie, "")
        novo = not valor or len(valor) > 200
        if novo:
            valor = secrets.token_urlsafe(32)
        resposta = self._html(montar(self._assinar(cookie, valor)), status)
        if novo:
            resposta.set_cookie(
                cookie,
                valor,
                max_age=3600,
                path=caminho,
                httponly=True,
                samesite="strict",
                secure=self._seguro,
            )
        return resposta

    async def _campos(self, request: Request, cookie: str) -> dict[str, str] | Response:
        form = await request.form()
        campos: dict[str, str] = {}
        for nome, limite in _LIMITES.items():
            valor = form.get(nome, "")
            if not isinstance(valor, str) or len(valor) > limite:
                return self._html(
                    paginas.pagina_mensagem("Pedido inválido", "Abra a página de novo."), 400
                )
            campos[nome] = valor
        valor_cookie = request.cookies.get(cookie, "")
        if (
            not valor_cookie
            or not campos["csrf"]
            or not secrets.compare_digest(
                self._assinar(cookie, valor_cookie).encode(), campos["csrf"].encode("utf-8")
            )
        ):
            return self._html(
                paginas.pagina_mensagem(
                    "A página expirou", "Abra o link de novo e tente outra vez."
                ),
                403,
            )
        return campos

    def _sem_banco(self, erro: Exception) -> Response:
        _logger.error("acesso: falha no banco (%s)", type(erro).__name__)
        return self._html(
            paginas.pagina_mensagem(
                "Não consegui falar com o banco", "Tente de novo em instantes."
            ),
            503,
        )

    def _sem_chave(self) -> Response:
        _logger.error("acesso: chave do 2FA ausente ou inválida")
        return self._html(
            paginas.pagina_mensagem(
                "Servidor sem configuração",
                "O servidor não está pronto para isto. Avise quem cuida dele.",
            ),
            500,
        )

    def _invalido(self) -> Response:
        return self._html(paginas.pagina_link_invalido(), 404)

    async def _registrar(
        self, tipo: str, usuario: Usuario, resumo: str, canal: str, request: Request
    ) -> None:
        try:
            await anyio.to_thread.run_sync(
                self._seguranca.registrar_pessoa, tipo, usuario.id, resumo, canal, origem(request)
            )
        except (psycopg.Error, ValueError) as erro:
            _logger.error("acesso: mudança feita sem registro (%s)", type(erro).__name__)

    # --- o link do dono ---

    def _tela_do_link(
        self, request: Request, token: str, link: Link, *, erro: str = "", status: int = 200
    ) -> Response:
        email = link.usuario.email

        def montar(csrf: str) -> str:
            if link.etapa == "totp":
                return paginas.pagina_codigo(csrf, token, erro=erro)
            if link.tipo == "primeiro_acesso":
                return paginas.pagina_criar_senha(csrf, token, email, erro=erro)
            if link.tipo == "senha":
                return paginas.pagina_senha_do_link(csrf, token, email, erro=erro)
            return paginas.pagina_senha_atual(csrf, token, email, erro=erro)

        return self._com_csrf(request, COOKIE, paginas.CAMINHO, montar, status)

    async def link_get(self, request: Request) -> Response:
        token = request.query_params.get("t", "")[:200]
        try:
            link = await anyio.to_thread.run_sync(self._cadastro.abrir_link, token, _passe(request))
        except psycopg.Error as erro:
            return self._sem_banco(erro)
        if link is None:
            return self._invalido()
        return self._tela_do_link(request, token, link)

    async def link_post(self, request: Request) -> Response:
        campos = await self._campos(request, COOKIE)
        if isinstance(campos, Response):
            return campos
        token, acao = campos["t"], campos["acao"]
        try:
            link = await anyio.to_thread.run_sync(self._cadastro.abrir_link, token, _passe(request))
            if link is None:
                return self._invalido()
            if acao == "senha" and link.tipo == "primeiro_acesso" and link.etapa == "inicio":
                return await self._criar_senha(request, token, link, campos)
            if acao == "conferir" and link.tipo == "totp" and link.etapa == "inicio":
                return await self._conferir_senha(request, token, link, campos)
            if acao == "refazer" and link.etapa == "totp":
                return await self._mostrar_qr(request, token)
            if acao == "codigo" and link.etapa == "totp":
                return await self._confirmar_codigo(request, token, link, campos)
            if acao == "trocar" and link.tipo == "senha":
                return await self._trocar_pelo_link(request, token, link, campos)
        except TotpError:
            return self._sem_chave()
        except psycopg.Error as erro:
            return self._sem_banco(erro)
        return self._html(paginas.pagina_mensagem("Pedido inválido", "Abra o link de novo."), 400)

    async def _de_novo(self, request: Request, token: str, erro: str, status: int) -> Response:
        """Mostra a tela certa para o estado atual do link, com o erro; ou "link inválido"."""
        link = await anyio.to_thread.run_sync(self._cadastro.abrir_link, token, _passe(request))
        if link is None:
            return self._invalido()
        return self._tela_do_link(request, token, link, erro=erro, status=status)

    async def _criar_senha(
        self, request: Request, token: str, link: Link, campos: dict[str, str]
    ) -> Response:
        if campos["senha"] != campos["senha2"]:
            return self._tela_do_link(request, token, link, erro=MSG_DIFERENTES, status=400)
        try:
            preparo = await anyio.to_thread.run_sync(
                self._cadastro.link_criar_senha,
                token,
                campos["senha"],
                _passe(request),
                limiter=self._conferencias,
            )
        except UsuarioError as erro:
            return self._tela_do_link(request, token, link, erro=str(erro), status=400)
        if preparo is None:
            return self._invalido()
        await self._registrar("senha_trocada", link.usuario, "primeiro_acesso", "conta", request)
        return self._com_csrf(
            request, COOKIE, paginas.CAMINHO, lambda csrf: paginas.pagina_qr(csrf, token, preparo)
        )

    async def _conferir_senha(
        self, request: Request, token: str, link: Link, campos: dict[str, str]
    ) -> Response:
        preparo = await anyio.to_thread.run_sync(
            self._cadastro.link_conferir_senha,
            token,
            campos["senha"],
            _passe(request),
            limiter=self._conferencias,
        )
        if preparo is None:
            _logger.warning("acesso: senha errada num link de novo 2FA")
            return await self._de_novo(request, token, "Senha incorreta.", 401)
        return self._com_csrf(
            request, COOKIE, paginas.CAMINHO, lambda csrf: paginas.pagina_qr(csrf, token, preparo)
        )

    async def _mostrar_qr(self, request: Request, token: str) -> Response:
        preparo = await anyio.to_thread.run_sync(
            self._cadastro.link_refazer_totp, token, _passe(request)
        )
        if preparo is None:
            return self._invalido()
        return self._com_csrf(
            request, COOKIE, paginas.CAMINHO, lambda csrf: paginas.pagina_qr(csrf, token, preparo)
        )

    async def _confirmar_codigo(
        self, request: Request, token: str, link: Link, campos: dict[str, str]
    ) -> Response:
        certo = await anyio.to_thread.run_sync(
            self._cadastro.link_confirmar_totp, token, campos["codigo"], _passe(request)
        )
        if not certo:
            _logger.warning("acesso: código errado ao ligar o 2FA")
            return await self._de_novo(request, token, MSG_CODIGO, 401)
        await self._registrar("pessoa_alterada", link.usuario, "2fa_ligado", "conta", request)
        _logger.info("acesso: pessoa %s ligou o 2FA", link.usuario.id)
        return self._html(
            paginas.pagina_pronto(
                "Tudo pronto",
                "A sua senha e o código do celular estão valendo.",
                dono=link.usuario.papel == PAPEL_DONO,
            )
        )

    async def _trocar_pelo_link(
        self, request: Request, token: str, link: Link, campos: dict[str, str]
    ) -> Response:
        if campos["senha"] != campos["senha2"]:
            return self._tela_do_link(request, token, link, erro=MSG_DIFERENTES, status=400)
        try:
            certo = await anyio.to_thread.run_sync(
                self._cadastro.link_trocar_senha,
                token,
                campos["senha"],
                campos["codigo"],
                limiter=self._conferencias,
            )
        except UsuarioError as erro:
            return self._tela_do_link(request, token, link, erro=str(erro), status=400)
        if not certo:
            _logger.warning("acesso: código errado num link de nova senha")
            return await self._de_novo(request, token, "Código incorreto.", 401)
        await self._registrar("senha_trocada", link.usuario, "link", "conta", request)
        _logger.info("acesso: pessoa %s criou senha nova pelo link", link.usuario.id)
        return self._html(
            paginas.pagina_pronto(
                "Senha nova salva",
                "Os aplicativos que estavam conectados precisam entrar de novo.",
                dono=link.usuario.papel == PAPEL_DONO,
            )
        )

    # --- troca de senha pela própria pessoa ---

    def _tela_da_senha(
        self, request: Request, *, email: str = "", erro: str = "", status: int = 200
    ) -> Response:
        return self._com_csrf(
            request,
            COOKIE_SENHA,
            "/conta",
            lambda csrf: paginas.pagina_trocar_senha(csrf, email=email, erro=erro),
            status,
        )

    async def senha_get(self, request: Request) -> Response:
        return self._tela_da_senha(request)

    def _conferir(
        self, email: str, senha: str, codigo: str
    ) -> tuple[Usuario | None, int | None, Fator]:
        """Senha primeiro; o código só é olhado se a senha estiver certa."""
        usuario = self._cadastro.verificar_senha(email, senha)
        if usuario is None:
            return None, None, "senha"
        if not usuario.totp_ativo or not self._cadastro.verificar_segundo_fator(usuario.id, codigo):
            return None, usuario.id, "segundo_fator"
        return usuario, usuario.id, "segundo_fator"

    async def senha_post(self, request: Request) -> Response:
        campos = await self._campos(request, COOKIE_SENHA)
        if isinstance(campos, Response):
            return campos
        email, quem = campos["email"], origem(request)
        if campos["senha"] != campos["senha2"]:
            return self._tela_da_senha(request, email=email, erro=MSG_DIFERENTES, status=400)
        try:
            self._cadastro.validar_senha_nova(campos["senha"], email)
        except UsuarioError as erro:
            # E-mail fora do formato cai na mesma resposta de quem errou a senha.
            mensagem = MSG_ERRO if "E-mail" in str(erro) else str(erro)
            return self._tela_da_senha(request, email=email, erro=mensagem, status=400)
        try:
            situacao = await anyio.to_thread.run_sync(
                self._bloqueio.verificar, email, quem, "conta"
            )
            if situacao.bloqueado:
                _logger.warning("acesso: troca de senha bloqueada por tentativas demais")
                bloqueada = self._tela_da_senha(request, email=email, erro=MSG_BLOQUEIO, status=429)
                bloqueada.headers["Retry-After"] = str(situacao.espere_segundos)
                return bloqueada
            usuario, conhecido, fator = await anyio.to_thread.run_sync(
                self._conferir,
                email,
                campos["atual"],
                campos["codigo"],
                limiter=self._conferencias,
            )
            if usuario is None:
                _logger.warning("acesso: troca de senha recusada")
                await anyio.to_thread.run_sync(
                    self._bloqueio.registrar_falha, email, quem, "conta", fator, conhecido
                )
                return self._tela_da_senha(request, email=email, erro=MSG_ERRO, status=401)
            await anyio.to_thread.run_sync(
                self._bloqueio.registrar_entrada, email, quem, "conta", usuario.id
            )
            await anyio.to_thread.run_sync(self._cadastro.trocar_senha, usuario.id, campos["senha"])
        except TotpError:
            return self._sem_chave()
        except UsuarioError as erro:
            return self._tela_da_senha(request, email=email, erro=str(erro), status=400)
        except psycopg.Error as erro:
            return self._sem_banco(erro)
        await self._registrar("senha_trocada", usuario, "pagina", "conta", request)
        _logger.info("acesso: pessoa %s trocou a senha", usuario.id)
        return self._html(
            paginas.pagina_pronto(
                "Senha trocada",
                "Os aplicativos que estavam conectados precisam entrar de novo.",
                dono=usuario.papel == PAPEL_DONO,
            )
        )


def montar_acesso(
    cadastro: CadastroUsuarios,
    config: Config,
    endereco: str,
    relogio: Callable[[], float] = time.time,
) -> list[Route]:
    return PaginasAcesso(cadastro, config, endereco, relogio).rotas
