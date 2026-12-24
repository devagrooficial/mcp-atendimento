"""Aplicação do servidor de autorização: rotas do OAuth + tela de login.

Uso: `uv run python -m mcp_atendimento oauth [--porta N]` (só neste computador).

As rotas são as do SDK (`mcp.server.auth`), montadas aqui para trocar uma peça: o SDK compara o
segredo do aplicativo em texto puro, e aqui o segredo só existe como hash no banco.

Endereços: /.well-known/oauth-authorization-server, /register, /authorize, /token, /revoke,
/entrar (telas de login, confirmação e conexão), /entrar/estilo.css e /entrar/entrar.js.
"""

from __future__ import annotations

import argparse
import base64
import hmac
import logging
import sys
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, replace
from urllib.parse import unquote

import anyio.to_thread
import uvicorn
from mcp.server.auth.handlers.authorize import AuthorizationHandler
from mcp.server.auth.handlers.metadata import MetadataHandler
from mcp.server.auth.handlers.register import RegistrationHandler
from mcp.server.auth.handlers.revoke import RevocationHandler
from mcp.server.auth.handlers.token import TokenHandler
from mcp.server.auth.middleware.client_auth import AuthenticationError, ClientAuthenticator
from mcp.server.auth.routes import build_metadata, validate_issuer_url
from mcp.server.auth.settings import ClientRegistrationOptions, RevocationOptions
from mcp.server.transport_security import RequestBodyLimitMiddleware
from mcp.shared.auth import OAuthClientInformationFull
from pydantic import AnyHttpUrl, BaseModel, ConfigDict
from starlette.applications import Starlette
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route, request_response
from starlette.types import ASGIApp

from mcp_atendimento import marca
from mcp_atendimento.bloqueio import Bloqueio
from mcp_atendimento.config import Config, ConfigError, ambiente, carregar
from mcp_atendimento.oauth_armazem import ArmazemOAuth, hash_valor
from mcp_atendimento.oauth_limites import JanelaDeContagem
from mcp_atendimento.oauth_paginas import MAX_CORPO_LOGIN, PaginasLogin, estatico
from mcp_atendimento.oauth_provedor import CAMINHO_LOGIN, ESCOPO, ProvedorOAuth
from mcp_atendimento.oauth_visual import CAMINHO_CSS, CAMINHO_JS, CAMINHO_MARCA
from mcp_atendimento.seguranca import anotar
from mcp_atendimento.sistema import ConfigSistema, carregar_sistema
from mcp_atendimento.totp import TotpError
from mcp_atendimento.usuarios import CadastroUsuarios

ENDERECOS_LOCAIS = ("127.0.0.1", "localhost", "::1")
MAX_CORPO_OAUTH = 16 * 1024
MAX_CORPO_REGISTRO = 32 * 1024
MAX_REGISTROS_POR_ORIGEM = 30
MAX_REGISTROS_TOTAL = 200
JANELA_REGISTRO = 3600


class _Endereco(BaseModel):
    """Guarda o endereço sem barra no fim: o issuer do RFC 8414 é comparado como texto."""

    model_config = ConfigDict(url_preserve_empty_path=True)
    url: AnyHttpUrl


def _basic(cabecalho: str) -> tuple[str, str]:
    try:
        texto = base64.b64decode(cabecalho.removeprefix("Basic "), validate=True).decode("utf-8")
        identificador, segredo = texto.split(":", 1)
    except ValueError as erro:
        raise AuthenticationError("Cabeçalho Basic inválido") from erro
    return unquote(identificador), unquote(segredo)


class AutenticadorCliente(ClientAuthenticator):
    """Confere o aplicativo no /token e no /revoke comparando o segredo pelo hash."""

    def __init__(self, provedor: ProvedorOAuth, armazem: ArmazemOAuth) -> None:
        super().__init__(provedor)
        self._provedor = provedor
        self._armazem = armazem

    async def authenticate_request(self, request: Request) -> OAuthClientInformationFull:
        form = await request.form()
        cabecalho = request.headers.get("Authorization", "")
        client_id = form.get("client_id")
        basico: tuple[str, str] | None = None
        if cabecalho.startswith("Basic "):
            basico = _basic(cabecalho)
            if not client_id:
                client_id = basico[0]
        if not client_id or not isinstance(client_id, str):
            raise AuthenticationError("Falta o client_id")

        cliente = await self._provedor.get_client(client_id)
        if cliente is None:
            raise AuthenticationError("client_id desconhecido")
        achado = await anyio.to_thread.run_sync(self._armazem.obter_cliente, client_id)
        segredo_hash = None if achado is None else achado[1]

        metodo = cliente.token_endpoint_auth_method
        enviado: str | None = None
        if metodo == "client_secret_basic":
            if basico is None or basico[0] != client_id:
                raise AuthenticationError("Falta a autenticação Basic deste aplicativo")
            enviado = basico[1]
        elif metodo == "client_secret_post":
            bruto = form.get("client_secret")
            enviado = bruto if isinstance(bruto, str) else None
        elif metodo != "none":
            raise AuthenticationError("Método de autenticação não aceito")

        if metodo != "none" and segredo_hash is None:
            raise AuthenticationError("Aplicativo sem segredo guardado")
        if segredo_hash is not None:
            if not enviado:
                raise AuthenticationError("Falta o client_secret")
            if not hmac.compare_digest(segredo_hash.encode(), hash_valor(enviado).encode()):
                raise AuthenticationError("client_secret incorreto")
        anotar("cliente_autenticado", client_id)
        return cliente


def _limitado(app: ASGIApp, tamanho: int = MAX_CORPO_OAUTH) -> ASGIApp:
    return RequestBodyLimitMiddleware(app, tamanho)


def origem(request: Request) -> str:
    return request.client.host if request.client else "?"


def _registro_limitado(
    tratar: Callable[[Request], Awaitable[Response]],
    por_origem: JanelaDeContagem,
    total: JanelaDeContagem,
) -> ASGIApp:
    """Poucos registros por hora por origem e no total: o /register é aberto a qualquer um."""

    async def endpoint(request: Request) -> Response:
        quem = origem(request)
        if por_origem.cheia(quem) or total.cheia("*"):
            return JSONResponse(
                {
                    "error": "temporarily_unavailable",
                    "error_description": "Registros demais agora. Tente mais tarde.",
                },
                status_code=429,
                headers={"Cache-Control": "no-store"},
            )
        por_origem.registrar(quem)
        total.registrar("*")
        return await tratar(request)

    return request_response(endpoint)


@dataclass(frozen=True)
class PecasOAuth:
    """As rotas do login e as peças que o servidor MCP reaproveita para conferir o token."""

    rotas: list[Route]
    provedor: ProvedorOAuth
    armazem: ArmazemOAuth
    cadastro: CadastroUsuarios


def montar_oauth(
    config: Config,
    relogio: Callable[[], float] = time.time,
    cadastro: CadastroUsuarios | None = None,
    sistema: ConfigSistema | None = None,
) -> PecasOAuth:
    """Monta as rotas do login. Recusa subir se a configuração não for segura."""
    armazem = ArmazemOAuth(config, relogio)
    cadastro = cadastro or CadastroUsuarios(config, relogio)
    cadastro.exigir_cifra()
    provedor = ProvedorOAuth(config, armazem)
    issuer = _Endereco.model_validate({"url": provedor.issuer}).url
    try:
        validate_issuer_url(issuer)
    except ValueError as erro:
        raise ConfigError(f"MCP_URL_BASE recusado: {erro}.") from erro

    registro = ClientRegistrationOptions(
        enabled=True, valid_scopes=[ESCOPO], default_scopes=[ESCOPO]
    )
    revogacao = RevocationOptions(enabled=True)
    metadados = build_metadata(issuer, None, registro, revogacao)
    autenticador = AutenticadorCliente(provedor, armazem)
    paginas = PaginasLogin(
        armazem,
        cadastro,
        provedor.issuer,
        Bloqueio(config, relogio),
        sistema or carregar_sistema(),
    )
    registros_origem = JanelaDeContagem(MAX_REGISTROS_POR_ORIGEM, JANELA_REGISTRO, relogio)
    registros_total = JanelaDeContagem(MAX_REGISTROS_TOTAL, JANELA_REGISTRO, relogio)

    rotas = [
        Route(
            "/.well-known/oauth-authorization-server",
            endpoint=CORSMiddleware(
                request_response(MetadataHandler(metadados).handle),
                allow_origins="*",
                allow_methods=["GET", "OPTIONS"],
            ),
            methods=["GET", "OPTIONS"],
        ),
        Route(
            "/authorize",
            endpoint=_limitado(request_response(AuthorizationHandler(provedor).handle)),
            methods=["GET", "POST"],
        ),
        Route(
            "/token",
            endpoint=_limitado(request_response(TokenHandler(provedor, autenticador).handle)),
            methods=["POST"],
        ),
        Route(
            "/register",
            endpoint=_limitado(
                _registro_limitado(
                    RegistrationHandler(provedor, registro).handle,
                    registros_origem,
                    registros_total,
                ),
                MAX_CORPO_REGISTRO,
            ),
            methods=["POST"],
        ),
        Route(
            "/revoke",
            endpoint=_limitado(request_response(RevocationHandler(provedor, autenticador).handle)),
            methods=["POST"],
        ),
        Route(CAMINHO_LOGIN, endpoint=paginas.entrar_get, methods=["GET"]),
        Route(CAMINHO_CSS, endpoint=estatico, methods=["GET"]),
        Route(CAMINHO_JS, endpoint=estatico, methods=["GET"]),
        Route(CAMINHO_MARCA + "/{nome}", endpoint=marca.servir, methods=["GET"]),
        Route(
            CAMINHO_LOGIN,
            endpoint=_limitado(request_response(paginas.entrar_post), MAX_CORPO_LOGIN),
            methods=["POST"],
        ),
    ]
    return PecasOAuth(rotas, provedor, armazem, cadastro)


def criar_app(
    config: Config,
    relogio: Callable[[], float] = time.time,
    cadastro: CadastroUsuarios | None = None,
    sistema: ConfigSistema | None = None,
) -> Starlette:
    """Servidor de login sozinho (sem o MCP). O conector em modo HTTP já traz estas rotas."""
    pecas = montar_oauth(config, relogio, cadastro, sistema)
    app = Starlette(routes=pecas.rotas)
    app.state.provedor = pecas.provedor
    app.state.armazem = pecas.armazem
    return app


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m mcp_atendimento oauth",
        description="Servidor de login (OAuth) do conector. Só neste computador.",
    )
    parser.add_argument("--porta", type=int, help="padrão: MCP_HTTP_PORTA ou 8768")
    args = parser.parse_args(argv)
    try:
        config = carregar(ambiente())
        if config.http_host not in ENDERECOS_LOCAIS:
            raise ConfigError("O servidor de login só pode ficar neste computador (127.0.0.1).")
        porta = args.porta or config.http_porta
        if not 1 <= porta <= 65535:
            raise ConfigError("A porta precisa estar entre 1 e 65535.")
        if args.porta and not config.url_base:
            config = _com_porta(config, porta)
        app = criar_app(config)
    except (ConfigError, TotpError) as erro:
        print(f"Não foi possível iniciar: {erro}", file=sys.stderr)
        return 2
    logging.basicConfig(level=logging.INFO)
    uvicorn.run(app, host=config.http_host, port=porta, log_level="warning")
    return 0


def _com_porta(config: Config, porta: int) -> Config:
    return replace(config, http_porta=porta)
