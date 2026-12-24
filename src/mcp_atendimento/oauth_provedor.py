"""Servidor de autorização OAuth 2.1 do conector, sobre o suporte de auth do SDK `mcp`.

O SDK cuida do protocolo (metadata RFC 8414, registro RFC 7591, /authorize, /token, /revoke,
PKCE S256). Aqui ficam as regras que o SDK deixa abertas e que a especificação do MCP pede:

- `state` obrigatório, `redirect_uri` sempre explícito e igual a um endereço registrado;
- `resource` (RFC 8707) obrigatório e igual ao endereço do conector;
- aplicativos só podem se registrar com endereços de retorno https (ou http em localhost);
- o pedido só termina na tela de senha + código do celular (`oauth_paginas.py`);
- tokens opacos, só o hash no banco, renovação rotativa (ver `oauth_armazem.py`).

O que não bate com isso é recusado; nada é completado "no jeito".
"""

from __future__ import annotations

import re
from urllib.parse import quote, urlparse

import anyio.to_thread
from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    IdentityAssertionParams,
    RefreshToken,
    RegistrationError,
    TokenError,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import AnyUrl

from mcp_atendimento.config import Config
from mcp_atendimento.oauth_armazem import ArmazemOAuth, LimiteError, TokensEmitidos
from mcp_atendimento.seguranca import anotar

ESCOPO = "dados:ler"
CAMINHO_LOGIN = "/entrar"
CAMINHO_MCP = "/mcp"

_LOCAIS = ("localhost", "127.0.0.1", "[::1]", "::1")
_CHALLENGE = re.compile(r"^[A-Za-z0-9_-]{43}$")
_CONTROLE = re.compile(r"[\x00-\x1f\x7f]")
_GRANTS_PERMITIDOS = frozenset({"authorization_code", "refresh_token"})
_METODOS_AUTENTICACAO = frozenset({"none", "client_secret_post", "client_secret_basic"})
MAX_REDIRECTS = 5
MAX_STATE = 512


def endereco_base(config: Config) -> str:
    """Endereço do servidor (sem barra no fim): MCP_URL_BASE ou o endereço local do .env."""
    return config.url_base or f"http://{config.http_host}:{config.http_porta}"


def redirect_valido(endereco: str, hosts_permitidos: tuple[str, ...] = ()) -> bool:
    """https, ou http só em localhost. Sem usuário/senha, sem fragmento, sem coringa.

    Se `hosts_permitidos` não for vazio, o site também precisa estar na lista (localhost sempre
    vale)."""
    if len(endereco) > 2000 or "*" in endereco or _CONTROLE.search(endereco):
        return False
    try:
        partes = urlparse(endereco)
        host = partes.hostname
    except ValueError:
        return False
    if not host or partes.username or partes.password or partes.fragment:
        return False
    if partes.scheme == "http":
        return host in _LOCAIS
    if partes.scheme != "https":
        return False
    return not hosts_permitidos or host in _LOCAIS or host.lower() in hosts_permitidos


class ProvedorOAuth:
    def __init__(self, config: Config, armazem: ArmazemOAuth) -> None:
        self._armazem = armazem
        self._hosts_retorno = config.hosts_retorno
        self.issuer = endereco_base(config)
        self.resource = self.issuer + CAMINHO_MCP

    # --- aplicativos ---

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        achado = await anyio.to_thread.run_sync(self._armazem.obter_cliente, client_id)
        if achado is None:
            return None
        dados, _ = achado
        return OAuthClientInformationFull.model_validate({**dados, "client_id": client_id})

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        self._validar_registro(client_info)
        dados = client_info.model_dump(mode="json", exclude={"client_secret"})
        try:
            await anyio.to_thread.run_sync(
                self._armazem.registrar_cliente,
                client_info.client_id,
                dados,
                client_info.client_secret,
            )
        except LimiteError as erro:
            raise RegistrationError(
                "invalid_client_metadata", "Há aplicativos registrados demais."
            ) from erro

    def _validar_registro(self, info: OAuthClientInformationFull) -> None:
        enderecos = [str(u) for u in info.redirect_uris or []]
        if not enderecos or len(enderecos) > MAX_REDIRECTS:
            raise RegistrationError(
                "invalid_redirect_uri", f"Informe de 1 a {MAX_REDIRECTS} endereços de retorno."
            )
        for endereco in enderecos:
            if not redirect_valido(endereco, self._hosts_retorno):
                raise RegistrationError(
                    "invalid_redirect_uri",
                    "Endereço de retorno recusado: use https (ou http em localhost), sem "
                    "fragmento, sem usuário e sem coringa"
                    + (", e de um site permitido neste conector." if self._hosts_retorno else "."),
                )
        if not set(info.grant_types) <= _GRANTS_PERMITIDOS:
            raise RegistrationError(
                "invalid_client_metadata",
                "grant_types só pode ter authorization_code e refresh_token.",
            )
        if info.response_types != ["code"]:
            raise RegistrationError("invalid_client_metadata", "response_types precisa ser code.")
        if info.token_endpoint_auth_method not in _METODOS_AUTENTICACAO:
            raise RegistrationError(
                "invalid_client_metadata", "token_endpoint_auth_method não aceito."
            )
        if info.client_name is not None and (
            len(info.client_name) > 100 or _CONTROLE.search(info.client_name)
        ):
            raise RegistrationError("invalid_client_metadata", "client_name inválido.")

    # --- pedido de autorização ---

    async def authorize(
        self, client: OAuthClientInformationFull, params: AuthorizationParams
    ) -> str:
        if not params.state:
            raise AuthorizeError("invalid_request", "O parâmetro state é obrigatório.")
        if len(params.state) > MAX_STATE:
            raise AuthorizeError("invalid_request", f"O state passa de {MAX_STATE} caracteres.")
        if not params.redirect_uri_provided_explicitly:
            raise AuthorizeError("invalid_request", "O parâmetro redirect_uri é obrigatório.")
        if not _CHALLENGE.match(params.code_challenge):
            raise AuthorizeError(
                "invalid_request", "code_challenge precisa ser um SHA-256 em base64url (S256)."
            )
        if params.resource != self.resource:
            raise AuthorizeError(
                "invalid_target", "O parâmetro resource é obrigatório e precisa ser este conector."
            )
        escopos = params.scopes or (client.scope or ESCOPO).split()
        if set(escopos) != {ESCOPO}:
            raise AuthorizeError("invalid_scope", f"Só existe o escopo {ESCOPO}.")
        try:
            pedido = await anyio.to_thread.run_sync(
                self._armazem.criar_pedido,
                client.client_id,
                {
                    "state": params.state,
                    "escopos": [ESCOPO],
                    "code_challenge": params.code_challenge,
                    "redirect_uri": str(params.redirect_uri),
                    "resource": params.resource,
                },
            )
        except LimiteError as erro:
            raise AuthorizeError(
                "temporarily_unavailable", "Pedidos demais agora. Tente de novo em alguns minutos."
            ) from erro
        return f"{self.issuer}{CAMINHO_LOGIN}?pedido={quote(pedido)}"

    # --- código → tokens ---

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        achado = await anyio.to_thread.run_sync(
            self._armazem.carregar_codigo, client.client_id, authorization_code
        )
        if achado is None:
            return None
        return AuthorizationCode(
            code=authorization_code,
            scopes=achado.escopos,
            expires_at=achado.expira_em,
            client_id=achado.client_id,
            code_challenge=achado.code_challenge,
            redirect_uri=AnyUrl(achado.redirect_uri),
            redirect_uri_provided_explicitly=True,
            resource=achado.resource,
            subject=str(achado.usuario_id),
        )

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        tokens = await anyio.to_thread.run_sync(
            self._armazem.trocar_codigo, client.client_id, authorization_code.code
        )
        if tokens is None:
            raise TokenError("invalid_grant", "O código de autorização não vale mais.")
        return _resposta(tokens)

    # --- renovação ---

    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> RefreshToken | None:
        achado = await anyio.to_thread.run_sync(
            self._armazem.carregar_refresh, client.client_id, refresh_token
        )
        if achado is None:
            return None
        return RefreshToken(
            token=refresh_token,
            client_id=achado.client_id,
            scopes=achado.escopos,
            expires_at=int(achado.expira_em),
            resource=achado.resource,
            subject=str(achado.usuario_id),
        )

    async def exchange_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: RefreshToken,
        scopes: list[str],
    ) -> OAuthToken:
        tokens = await anyio.to_thread.run_sync(
            self._armazem.renovar, client.client_id, refresh_token.token, scopes
        )
        if tokens is None:
            raise TokenError("invalid_grant", "O token de renovação não vale mais.")
        return _resposta(tokens)

    # --- uso do token de acesso e revogação ---

    async def load_access_token(self, token: str) -> AccessToken | None:
        achado = await anyio.to_thread.run_sync(self._armazem.carregar_acesso, token)
        if achado is None:
            return None
        anotar("cliente_do_token", achado.client_id)
        return AccessToken(
            token=token,
            client_id=achado.client_id,
            scopes=achado.escopos,
            expires_at=int(achado.expira_em),
            resource=achado.resource,
            subject=str(achado.usuario_id),
            claims={
                "iss": self.issuer,
                "papel": achado.papel,
                "sistema": achado.sistema,
                "email": achado.email,
            },
        )

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        await anyio.to_thread.run_sync(self._armazem.revogar_familia_do_token, token.token)

    async def exchange_identity_assertion(
        self, client: OAuthClientInformationFull, params: IdentityAssertionParams
    ) -> OAuthToken:
        raise TokenError("unsupported_grant_type", "Este servidor não aceita esse tipo de pedido.")


def _resposta(tokens: TokensEmitidos) -> OAuthToken:
    return OAuthToken(
        access_token=tokens.acesso,
        expires_in=tokens.expira_em_segundos,
        scope=" ".join(tokens.escopos),
        refresh_token=tokens.refresh,
    )
