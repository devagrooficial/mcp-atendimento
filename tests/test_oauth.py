"""Login OAuth do conector: protocolo, tela de senha + código do celular, tokens e revogação.

Só dados fictícios (@exemplo.test) e só o banco de teste. O relógio é controlado pelo teste.
"""

from __future__ import annotations

import base64
import hashlib
import html
import re
import secrets
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass, replace
from typing import Any
from urllib.parse import parse_qs, urlparse

import psycopg
import pytest
from starlette.testclient import TestClient

from apoio_totp import CHAVE_TESTE
from mcp_atendimento.banco import _conectar_admin
from mcp_atendimento.bloqueio import Bloqueio
from mcp_atendimento.config import Config, ConfigError, ambiente
from mcp_atendimento.oauth_app import criar_app
from mcp_atendimento.oauth_armazem import ArmazemOAuth
from mcp_atendimento.oauth_paginas import MSG_ERRO
from mcp_atendimento.oauth_provedor import redirect_valido
from mcp_atendimento.sistema import ROTULOS
from mcp_atendimento.totp import TotpError, codigo_do_passo, passo_de
from mcp_atendimento.usuarios import CadastroUsuarios

EMAIL = "maria@exemplo.test"
SENHA = "senha-ficticia-123"
REDIRECT = "http://localhost:3000/callback"
ISSUER = "http://127.0.0.1:8765"
RESOURCE = ISSUER + "/mcp"

Conn = psycopg.Connection[tuple[object, ...]]
TABELAS_OAUTH = (
    "mcp_auth.oauth_tokens, mcp_auth.oauth_codigos, mcp_auth.oauth_pedidos, "
    "mcp_auth.oauth_clientes, mcp_auth.codigos_recuperacao, mcp_auth.links, "
    "mcp_auth.usuarios, "
    "mcp_log.seguranca"
)


class Relogio:
    def __init__(self) -> None:
        self.agora = time.time()

    def __call__(self) -> float:
        return self.agora


@dataclass
class Pessoa:
    id: int
    segredo: str


@dataclass
class Mundo:
    config: Config
    relogio: Relogio
    cadastro: CadastroUsuarios
    armazem: ArmazemOAuth
    cliente: TestClient
    pessoa: Pessoa
    admin: Conn

    def codigo_celular(self) -> str:
        """O código que o app do celular mostra agora; avança o relógio para o próximo."""
        codigo = codigo_do_passo(self.pessoa.segredo, passo_de(self.relogio.agora))
        self.relogio.agora += 30
        return codigo


@pytest.fixture
def admin_auto(banco_teste: str) -> Iterator[Conn]:
    with _conectar_admin(ambiente(), banco_teste) as conn:
        conn.autocommit = True
        conn.execute(f"truncate {TABELAS_OAUTH} restart identity")
        yield conn
        conn.execute(f"truncate {TABELAS_OAUTH} restart identity")


def _config(config: Config) -> Config:
    return replace(
        config, chave_totp=CHAVE_TESTE, url_base="", http_host="127.0.0.1", http_porta=8765
    )


def _criar_pessoa(cadastro: CadastroUsuarios, relogio: Relogio, email: str = EMAIL) -> Pessoa:
    cadastro.criar(email, "Maria Fictícia", "dono", "empresa-ficticia", SENHA)
    preparo = cadastro.preparar_totp(email)
    codigo = codigo_do_passo(preparo.segredo, passo_de(relogio.agora))
    assert cadastro.confirmar_totp(email, codigo)
    relogio.agora += 30
    usuario_id = next(u.id for u in cadastro.listar() if u.email == email)
    return Pessoa(usuario_id, preparo.segredo)


@pytest.fixture
def mundo(config: Config, admin_auto: Conn) -> Iterator[Mundo]:
    cfg = _config(config)
    relogio = Relogio()
    cadastro = CadastroUsuarios(cfg, relogio)
    pessoa = _criar_pessoa(cadastro, relogio)
    app = criar_app(cfg, relogio, cadastro)
    with TestClient(app, base_url=ISSUER, follow_redirects=False) as cliente:
        yield Mundo(cfg, relogio, cadastro, ArmazemOAuth(cfg, relogio), cliente, pessoa, admin_auto)


# --- ajudas do protocolo ---


def pkce() -> tuple[str, str]:
    verificador = secrets.token_urlsafe(48)
    desafio = base64.urlsafe_b64encode(hashlib.sha256(verificador.encode()).digest())
    return verificador, desafio.decode().rstrip("=")


def registrar(
    mundo: Mundo,
    *,
    metodo: str = "none",
    redirect: str = REDIRECT,
    nome: str = "Aplicativo de Teste",
    **extra: Any,
) -> dict[str, Any]:
    corpo = {
        "redirect_uris": [redirect],
        "client_name": nome,
        "token_endpoint_auth_method": metodo,
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        **extra,
    }
    resposta = mundo.cliente.post("/register", json=corpo)
    assert resposta.status_code == 201, resposta.text
    return dict(resposta.json())


def parametros(app: dict[str, Any], desafio: str, **mudar: str | None) -> dict[str, str]:
    base: dict[str, str | None] = {
        "response_type": "code",
        "client_id": app["client_id"],
        "redirect_uri": REDIRECT,
        "code_challenge": desafio,
        "code_challenge_method": "S256",
        "state": "estado-123",
        "resource": RESOURCE,
        **mudar,
    }
    return {k: v for k, v in base.items() if v is not None}


def iniciar(mundo: Mundo, app: dict[str, Any], desafio: str, **mudar: str | None) -> str:
    """Faz o /authorize e devolve o endereço da tela de login."""
    resposta = mundo.cliente.get("/authorize", params=parametros(app, desafio, **mudar))
    assert resposta.status_code == 302, resposta.text
    local = resposta.headers["location"]
    assert local.startswith(ISSUER + "/entrar?pedido="), local
    return local


def csrf_da_pagina(texto: str) -> str:
    achado = re.search(r'name="csrf" value="([^"]+)"', texto)
    assert achado, "a tela não trouxe o campo CSRF"
    return achado.group(1)


def pedido_da_url(url: str) -> str:
    return parse_qs(urlparse(url).query)["pedido"][0]


def enviar_login(
    mundo: Mundo,
    url_login: str,
    *,
    email: str = EMAIL,
    senha: str = SENHA,
    codigo: str | None = None,
    acao: str = "entrar",
    autorizar: bool = True,
) -> Any:
    """Passo 1 (senha e código). Se deu certo e `autorizar`, faz também o passo 2 (Autorizar)."""
    pagina = mundo.cliente.get(url_login)
    assert pagina.status_code in (200, 401), pagina.text
    resposta = mundo.cliente.post(
        "/entrar",
        data={
            "pedido": pedido_da_url(url_login),
            "csrf": csrf_da_pagina(pagina.text),
            "email": email,
            "senha": senha,
            "codigo": codigo if codigo is not None else mundo.codigo_celular(),
            "acao": acao,
        },
    )
    if autorizar and acao == "entrar" and resposta.status_code == 200:
        assert "Confirme a conexão" in resposta.text
        return mundo.cliente.post(
            "/entrar",
            data={
                "pedido": pedido_da_url(url_login),
                "csrf": csrf_da_pagina(resposta.text),
                "acao": "autorizar",
            },
        )
    return resposta


def destino(resposta: Any) -> str:
    """Para onde a página de "Conectado" ou "recusada" manda a pessoa de volta."""
    achado = re.search(r'id="seguir" href="([^"]+)"', resposta.text)
    assert achado, resposta.text
    return html.unescape(achado.group(1))


def conectar(mundo: Mundo, app: dict[str, Any], **mudar: str | None) -> tuple[str, str, str]:
    """Faz o login inteiro. Devolve (código, verificador, state)."""
    verificador, desafio = pkce()
    url = iniciar(mundo, app, desafio, **mudar)
    resposta = enviar_login(mundo, url)
    assert resposta.status_code == 200, resposta.text
    consulta = parse_qs(urlparse(destino(resposta)).query)
    return consulta["code"][0], verificador, consulta["state"][0]


def pedir_token(
    mundo: Mundo, app: dict[str, Any], codigo: str, verificador: str, **mudar: str | None
) -> Any:
    dados: dict[str, str | None] = {
        "grant_type": "authorization_code",
        "code": codigo,
        "code_verifier": verificador,
        "redirect_uri": REDIRECT,
        "client_id": app["client_id"],
        **mudar,
    }
    return mundo.cliente.post("/token", data={k: v for k, v in dados.items() if v is not None})


def tokens_novos(mundo: Mundo, app: dict[str, Any]) -> dict[str, Any]:
    codigo, verificador, _ = conectar(mundo, app)
    resposta = pedir_token(mundo, app, codigo, verificador)
    assert resposta.status_code == 200, resposta.text
    return dict(resposta.json())


def renovar(mundo: Mundo, app: dict[str, Any], refresh: str) -> Any:
    return mundo.cliente.post(
        "/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": refresh,
            "client_id": app["client_id"],
        },
    )


def acesso_vale(mundo: Mundo, token: str) -> bool:
    return mundo.armazem.carregar_acesso(token) is not None


def contar(mundo: Mundo, tabela: str) -> int:
    linha = mundo.admin.execute(f"select count(*) from mcp_auth.{tabela}").fetchone()
    assert linha is not None
    return int(linha[0])  # type: ignore[call-overload]


# --- metadata (RFC 8414) e registro (RFC 7591) ---


def test_metadata_do_servidor(mundo: Mundo) -> None:
    resposta = mundo.cliente.get("/.well-known/oauth-authorization-server")
    assert resposta.status_code == 200
    meta = resposta.json()
    assert meta["issuer"] == ISSUER
    assert meta["authorization_endpoint"] == ISSUER + "/authorize"
    assert meta["token_endpoint"] == ISSUER + "/token"
    assert meta["registration_endpoint"] == ISSUER + "/register"
    assert meta["revocation_endpoint"] == ISSUER + "/revoke"
    assert meta["code_challenge_methods_supported"] == ["S256"]
    assert meta["response_types_supported"] == ["code"]
    assert set(meta["grant_types_supported"]) == {"authorization_code", "refresh_token"}
    assert meta["scopes_supported"] == ["dados:ler"]


def test_registro_devolve_aplicativo_e_nao_guarda_segredo_em_texto(mundo: Mundo) -> None:
    app = registrar(mundo, metodo="client_secret_post")
    assert app["client_secret"]
    guardado = mundo.admin.execute(
        "select segredo_hash, dados::text from mcp_auth.oauth_clientes"
    ).fetchone()
    assert guardado is not None
    segredo_hash, dados = guardado
    assert app["client_secret"] not in str(segredo_hash) + str(dados)
    assert segredo_hash == hashlib.sha256(app["client_secret"].encode()).hexdigest()


def test_registro_sem_segredo_para_aplicativo_publico(mundo: Mundo) -> None:
    app = registrar(mundo, metodo="none")
    assert not app.get("client_secret")
    linha = mundo.admin.execute("select segredo_hash from mcp_auth.oauth_clientes").fetchone()
    assert linha == (None,)


@pytest.mark.parametrize(
    "redirect",
    [
        "http://exemplo.test/callback",
        "https://exemplo.test/callback#fragmento",
        "https://*.exemplo.test/callback",
        "https://usuario:senha@exemplo.test/callback",
        "javascript:alert(1)",
        "ftp://exemplo.test/arquivo",
        "myapp://callback",
        "/relativo",
    ],
)
def test_registro_recusa_endereco_de_retorno_perigoso(mundo: Mundo, redirect: str) -> None:
    resposta = mundo.cliente.post(
        "/register", json={"redirect_uris": [redirect], "client_name": "Ruim"}
    )
    assert resposta.status_code == 400
    assert contar(mundo, "oauth_clientes") == 0


@pytest.mark.parametrize(
    "extra",
    [
        {"grant_types": ["authorization_code", "urn:ietf:params:oauth:grant-type:jwt-bearer"]},
        {"grant_types": ["authorization_code", "implicit"]},
        {"grant_types": ["refresh_token"]},
        {"response_types": ["token"]},
        {"response_types": ["code", "token"]},
        {"token_endpoint_auth_method": "private_key_jwt"},
        {"client_name": "x" * 101},
        {"scope": "admin"},
    ],
)
def test_registro_recusa_pedidos_fora_do_combinado(mundo: Mundo, extra: dict[str, Any]) -> None:
    corpo = {"redirect_uris": [REDIRECT], "client_name": "Ruim", **extra}
    resposta = mundo.cliente.post("/register", json=corpo)
    assert resposta.status_code == 400, resposta.text
    assert contar(mundo, "oauth_clientes") == 0


def test_registro_recusa_mais_de_cinco_enderecos(mundo: Mundo) -> None:
    enderecos = [f"https://exemplo.test/cb{i}" for i in range(6)]
    resposta = mundo.cliente.post("/register", json={"redirect_uris": enderecos})
    assert resposta.status_code == 400


def test_registro_aceita_https_e_localhost() -> None:
    assert redirect_valido("https://claude.ai/api/mcp/auth_callback")
    assert redirect_valido("http://localhost:5555/callback")
    assert redirect_valido("http://127.0.0.1:5555/callback")
    assert not redirect_valido("http://claude.ai/api/mcp/auth_callback")
    assert not redirect_valido("http://localhost.exemplo.test/callback")


# --- /authorize: o que a especificação exige ---


def _erro_no_retorno(resposta: Any) -> dict[str, list[str]]:
    assert resposta.status_code == 302, resposta.text
    local = resposta.headers["location"]
    assert local.startswith(REDIRECT + "?"), local
    return parse_qs(urlparse(local).query)


def test_authorize_sem_state_e_recusado(mundo: Mundo) -> None:
    app = registrar(mundo)
    _, desafio = pkce()
    resposta = mundo.cliente.get("/authorize", params=parametros(app, desafio, state=None))
    assert _erro_no_retorno(resposta)["error"] == ["invalid_request"]
    assert contar(mundo, "oauth_pedidos") == 0


def test_authorize_sem_pkce_ou_com_plain_e_recusado(mundo: Mundo) -> None:
    app = registrar(mundo)
    _, desafio = pkce()
    sem_desafio = mundo.cliente.get(
        "/authorize", params=parametros(app, desafio, code_challenge=None)
    )
    assert _erro_no_retorno(sem_desafio)["error"] == ["invalid_request"]
    plain = mundo.cliente.get(
        "/authorize", params=parametros(app, desafio, code_challenge_method="plain")
    )
    assert _erro_no_retorno(plain)["error"] == ["invalid_request"]
    curto = mundo.cliente.get("/authorize", params=parametros(app, desafio, code_challenge="abc"))
    assert _erro_no_retorno(curto)["error"] == ["invalid_request"]
    assert contar(mundo, "oauth_pedidos") == 0


def test_authorize_sem_resource_ou_com_resource_errado_e_recusado(mundo: Mundo) -> None:
    app = registrar(mundo)
    _, desafio = pkce()
    for resource in (None, "https://outro.exemplo.test/mcp", ISSUER):
        resposta = mundo.cliente.get(
            "/authorize", params=parametros(app, desafio, resource=resource)
        )
        assert _erro_no_retorno(resposta)["error"] == ["invalid_target"]
    assert contar(mundo, "oauth_pedidos") == 0


def test_authorize_tipo_de_resposta_diferente_de_code_e_recusado(mundo: Mundo) -> None:
    app = registrar(mundo)
    _, desafio = pkce()
    resposta = mundo.cliente.get(
        "/authorize", params=parametros(app, desafio, response_type="token")
    )
    assert _erro_no_retorno(resposta)["error"] == ["unsupported_response_type"]


@pytest.mark.parametrize(
    "redirect",
    [
        REDIRECT + "/outro",
        REDIRECT + "?x=1",
        "http://localhost:3000/callback/",
        "http://localhost:3001/callback",
        "https://atacante.exemplo.test/callback",
        None,
    ],
)
def test_authorize_redirect_uri_precisa_ser_exato_e_explicito(
    mundo: Mundo, redirect: str | None
) -> None:
    app = registrar(mundo)
    _, desafio = pkce()
    resposta = mundo.cliente.get(
        "/authorize", params=parametros(app, desafio, redirect_uri=redirect)
    )
    # nunca redireciona para um endereço não registrado
    assert resposta.status_code in (302, 400)
    if resposta.status_code == 302:
        assert resposta.headers["location"].startswith(REDIRECT + "?error=")
    assert contar(mundo, "oauth_pedidos") == 0


def test_authorize_aplicativo_desconhecido_nao_redireciona(mundo: Mundo) -> None:
    _, desafio = pkce()
    resposta = mundo.cliente.get(
        "/authorize",
        params=parametros({"client_id": "nao-existe"}, desafio),
    )
    assert resposta.status_code == 400
    assert "location" not in resposta.headers


def test_authorize_escopo_desconhecido_e_recusado(mundo: Mundo) -> None:
    app = registrar(mundo)
    _, desafio = pkce()
    resposta = mundo.cliente.get("/authorize", params=parametros(app, desafio, scope="admin"))
    assert _erro_no_retorno(resposta)["error"] == ["invalid_scope"]


# --- tela de login ---


def test_tela_de_login_em_portugues_sem_nada_de_fora_e_com_protecoes(mundo: Mundo) -> None:
    app = registrar(mundo, nome="Claude <script>alert(1)</script>")
    _, desafio = pkce()
    url = iniciar(mundo, app, desafio)
    pagina = mundo.cliente.get(url)
    assert pagina.status_code == 200
    texto = pagina.text
    assert 'lang="pt-BR"' in texto
    for rotulo in ("Conector de dados", "E-mail", "Senha", "Código do celular", "Entrar", "Negar"):
        assert rotulo in texto
    assert "<script>" not in texto.lower()  # só o script próprio, por endereço
    assert "&lt;script&gt;" in texto  # o nome do aplicativo é mostrado, mas escapado
    assert "http://" not in texto.replace(REDIRECT.split("/callback")[0], "")  # nada externo
    assert "https://" not in texto
    assert "<style" not in texto.lower() and " style=" not in texto.lower()
    assert " onclick=" not in texto.lower() and "javascript:" not in texto.lower()
    assert 'inputmode="numeric"' in texto and 'autocomplete="one-time-code"' in texto
    assert 'data-carregando="Entrando…"' in texto
    assert "O que o aplicativo vai poder ver" not in texto  # só depois da senha certa
    h = pagina.headers
    assert h["cache-control"] == "no-store"
    assert h["x-frame-options"] == "DENY"
    assert h["referrer-policy"] == "no-referrer"
    csp = h["content-security-policy"]
    assert "default-src 'self'" in csp and "form-action 'self'" in csp
    assert "frame-ancestors 'none'" in csp and "base-uri 'none'" in csp
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp and "nonce" not in csp
    cookie = pagina.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie


def test_css_e_js_sao_servidos_pelo_proprio_conector_e_nao_chamam_ninguem(mundo: Mundo) -> None:
    css = mundo.cliente.get("/entrar/estilo.css")
    js = mundo.cliente.get("/entrar/entrar.js")
    assert css.status_code == 200 and css.headers["content-type"].startswith("text/css")
    assert js.status_code == 200 and "javascript" in js.headers["content-type"]
    assert css.headers["x-content-type-options"] == "nosniff"
    for texto in (css.text, js.text):
        assert "http://" not in texto and "https://" not in texto
        assert "@import" not in texto
    assert "url(" not in js.text
    # As fontes vêm do próprio conector; nenhum outro endereço aparece no CSS.
    assert re.findall(r"url\(([^)]*)\)", css.text) == [
        '"/entrar/marca/jakarta.woff2"',
        '"/entrar/marca/jetbrains-mono.woff2"',
    ]
    for nome, tipo in (("logo-escuro.png", "image/png"), ("jakarta.woff2", "font/woff2")):
        arquivo = mundo.cliente.get("/entrar/marca/" + nome)
        assert arquivo.status_code == 200 and arquivo.headers["content-type"].startswith(tipo)
        assert arquivo.headers["x-content-type-options"] == "nosniff"
    for nome in ("LICENCA-FONTES.txt", "outro.png", "..%2Festilo.css"):
        assert mundo.cliente.get("/entrar/marca/" + nome).status_code == 404, nome
    for chamada in ("fetch(", "XMLHttpRequest", "eval(", "innerHTML", "document.write"):
        assert chamada not in js.text
    assert "prefers-reduced-motion" in css.text and "prefers-color-scheme" in css.text
    assert "focus-visible" in css.text


def test_passo_confirmar_lista_as_areas_do_papel_e_so_aparece_depois_da_senha_certa(
    mundo: Mundo,
) -> None:
    app = registrar(mundo)
    _, desafio = pkce()
    url = iniciar(mundo, app, desafio)
    errada = enviar_login(mundo, url, senha="senha-errada-123", autorizar=False)
    assert errada.status_code == 401
    assert "O que o aplicativo vai poder ver" not in errada.text
    assert "Contas a pagar" not in errada.text
    # senha certa e código errado também não mostra nada
    recusado = enviar_login(mundo, url, codigo="123456", autorizar=False).text
    assert "Contas a pagar" not in recusado
    passo2 = enviar_login(mundo, url, autorizar=False)
    assert passo2.status_code == 200
    texto = passo2.text
    for nome in ROTULOS.values():
        assert nome in texto
    assert "O que o aplicativo vai poder ver" in texto
    assert "Não pode:" in texto and "mudar ou apagar nada" in texto
    assert "Maria Fictícia" in texto and "Dono" in texto
    assert "Autorizar" in texto and "Negar" in texto
    assert 'data-carregando="Conectando…"' in texto
    # ainda não nasceu código: só nasce quando a pessoa autoriza
    assert contar(mundo, "oauth_codigos") == 0


def test_passo_confirmar_de_outro_papel_mostra_so_as_areas_dele(mundo: Mundo) -> None:
    mundo.cadastro.criar("op@exemplo.test", "Fábio Fictício", "operacao", "empresa-ficticia", SENHA)
    mundo.pessoa = _preparar_2fa(mundo, "op@exemplo.test")
    app = registrar(mundo)
    url = iniciar(mundo, app, pkce()[1])
    texto = enviar_login(mundo, url, email="op@exemplo.test", autorizar=False).text
    assert "Quem está esperando" in texto and "Regras da empresa" in texto
    for fora in ("Tempo de resposta", "Resumo do período", "Movimento"):
        assert fora not in texto
    assert "Operação" in texto or "Operacao" in texto


def _preparar_2fa(mundo: Mundo, email: str) -> Pessoa:
    preparo = mundo.cadastro.preparar_totp(email)
    codigo = codigo_do_passo(preparo.segredo, passo_de(mundo.relogio.agora))
    assert mundo.cadastro.confirmar_totp(email, codigo)
    mundo.relogio.agora += 30
    usuario_id = next(u.id for u in mundo.cadastro.listar() if u.email == email)
    return Pessoa(usuario_id, preparo.segredo)


def test_autorizar_sem_ter_entrado_e_recusado_e_nao_cria_codigo(mundo: Mundo) -> None:
    app = registrar(mundo)
    url = iniciar(mundo, app, pkce()[1])
    csrf = csrf_da_pagina(mundo.cliente.get(url).text)
    resposta = mundo.cliente.post(
        "/entrar", data={"pedido": pedido_da_url(url), "csrf": csrf, "acao": "autorizar"}
    )
    assert resposta.status_code == 400
    assert contar(mundo, "oauth_codigos") == 0
    # nem mandando e-mail e senha certos junto: só a ação "entrar" confere senha
    resposta = mundo.cliente.post(
        "/entrar",
        data={
            "pedido": pedido_da_url(url),
            "csrf": csrf,
            "acao": "autorizar",
            "email": EMAIL,
            "senha": SENHA,
            "codigo": mundo.codigo_celular(),
        },
    )
    assert resposta.status_code == 400
    assert contar(mundo, "oauth_codigos") == 0


def test_autorizar_precisa_de_csrf_e_vale_uma_vez(mundo: Mundo) -> None:
    app = registrar(mundo)
    url = iniciar(mundo, app, pkce()[1])
    passo2 = enviar_login(mundo, url, autorizar=False)
    pedido, csrf = pedido_da_url(url), csrf_da_pagina(passo2.text)
    assert (
        mundo.cliente.post("/entrar", data={"pedido": pedido, "acao": "autorizar"}).status_code
        == 403
    )
    errado = {"pedido": pedido, "csrf": "x" * 43, "acao": "autorizar"}
    assert mundo.cliente.post("/entrar", data=errado).status_code == 403
    assert contar(mundo, "oauth_codigos") == 0
    certo = {"pedido": pedido, "csrf": csrf, "acao": "autorizar"}
    assert mundo.cliente.post("/entrar", data=certo).status_code == 200
    assert contar(mundo, "oauth_codigos") == 1
    assert mundo.cliente.post("/entrar", data=certo).status_code in (400, 403)
    assert contar(mundo, "oauth_codigos") == 1


def test_pessoa_desativada_entre_o_passo_1_e_o_passo_2_nao_recebe_codigo(mundo: Mundo) -> None:
    app = registrar(mundo)
    url = iniciar(mundo, app, pkce()[1])
    passo2 = enviar_login(mundo, url, autorizar=False)
    mundo.cadastro.desativar(EMAIL)
    resposta = mundo.cliente.post(
        "/entrar",
        data={
            "pedido": pedido_da_url(url),
            "csrf": csrf_da_pagina(passo2.text),
            "acao": "autorizar",
        },
    )
    assert resposta.status_code == 400
    assert contar(mundo, "oauth_codigos") == 0


def test_pedido_confirmado_vence_junto_com_o_pedido(mundo: Mundo) -> None:
    app = registrar(mundo)
    url = iniciar(mundo, app, pkce()[1])
    passo2 = enviar_login(mundo, url, autorizar=False)
    mundo.relogio.agora += 601
    resposta = mundo.cliente.post(
        "/entrar",
        data={
            "pedido": pedido_da_url(url),
            "csrf": csrf_da_pagina(passo2.text),
            "acao": "autorizar",
        },
    )
    assert resposta.status_code == 400
    assert contar(mundo, "oauth_codigos") == 0


def test_pagina_conectado_tem_nome_papel_atalho_e_segue_sozinha_em_2_segundos(
    mundo: Mundo,
) -> None:
    app = registrar(mundo, nome="Claude <b>x</b>")
    url = iniciar(mundo, app, pkce()[1])
    resposta = enviar_login(mundo, url)
    assert resposta.status_code == 200
    texto = resposta.text
    assert "Conectado ✓" in texto and "Você já pode voltar ao Claude" in texto
    assert "Claude &lt;b&gt;x&lt;/b&gt;" in texto and "Dono" in texto
    alvo = destino(resposta)
    assert alvo.startswith(REDIRECT + "?") and "code=" in alvo and "state=estado-123" in alvo
    assert f'<meta http-equiv="refresh" content="2;url={html.escape(alvo)}">' in texto
    assert "Voltar agora" in texto
    assert resposta.headers["cache-control"] == "no-store"
    assert resposta.headers["referrer-policy"] == "no-referrer"
    assert "form-action 'self'" in resposta.headers["content-security-policy"]
    assert "location" not in resposta.headers  # não é mais um redirecionamento do POST


def test_cookie_csrf_ganha_secure_quando_o_endereco_e_https(
    config: Config, admin_auto: Conn
) -> None:
    cfg = replace(_config(config), url_base="https://conector.exemplo.test")
    relogio = Relogio()
    cadastro = CadastroUsuarios(cfg, relogio)
    _criar_pessoa(cadastro, relogio)
    armazem = ArmazemOAuth(cfg, relogio)
    app = criar_app(cfg, relogio, cadastro)
    with TestClient(app, base_url="https://conector.exemplo.test", follow_redirects=False) as c:
        registro = c.post(
            "/register", json={"redirect_uris": [REDIRECT], "token_endpoint_auth_method": "none"}
        ).json()
        _, desafio = pkce()
        resposta = c.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": registro["client_id"],
                "redirect_uri": REDIRECT,
                "code_challenge": desafio,
                "code_challenge_method": "S256",
                "state": "s",
                "resource": "https://conector.exemplo.test/mcp",
            },
        )
        pagina = c.get(resposta.headers["location"])
        assert "secure" in pagina.headers["set-cookie"].lower()
    assert armazem is not None


def test_login_sem_csrf_ou_com_csrf_trocado_e_recusado(mundo: Mundo) -> None:
    app = registrar(mundo)
    _, desafio = pkce()
    url = iniciar(mundo, app, desafio)
    pedido = pedido_da_url(url)
    pagina = mundo.cliente.get(url)
    csrf = csrf_da_pagina(pagina.text)
    base = {
        "pedido": pedido,
        "email": EMAIL,
        "senha": SENHA,
        "codigo": mundo.codigo_celular(),
        "acao": "entrar",
    }
    # sem o campo
    assert mundo.cliente.post("/entrar", data=base).status_code == 403
    # campo errado
    assert mundo.cliente.post("/entrar", data={**base, "csrf": "x" * 43}).status_code == 403
    # campo certo, mas sem o cookie (outro navegador / pedido forjado de outro site)
    mundo.cliente.cookies.clear()
    assert mundo.cliente.post("/entrar", data={**base, "csrf": csrf}).status_code == 403
    assert contar(mundo, "oauth_codigos") == 0
    # nenhuma dessas recusas gastou tentativa do pedido
    linha = mundo.admin.execute("select tentativas from mcp_auth.oauth_pedidos").fetchone()
    assert linha == (0,)


def test_login_csrf_de_outro_pedido_nao_vale(mundo: Mundo) -> None:
    app = registrar(mundo)
    _, desafio = pkce()
    url_a = iniciar(mundo, app, desafio)
    url_b = iniciar(mundo, app, desafio)
    csrf_a = csrf_da_pagina(mundo.cliente.get(url_a).text)
    mundo.cliente.get(url_b)
    resposta = mundo.cliente.post(
        "/entrar",
        data={
            "pedido": pedido_da_url(url_b),
            "csrf": csrf_a,
            "email": EMAIL,
            "senha": SENHA,
            "codigo": mundo.codigo_celular(),
            "acao": "entrar",
        },
    )
    assert resposta.status_code == 403


def test_pedido_inexistente_ou_vencido_mostra_erro_sem_detalhes(mundo: Mundo) -> None:
    assert mundo.cliente.get("/entrar").status_code == 400
    assert mundo.cliente.get("/entrar?pedido=inventado").status_code == 400
    app = registrar(mundo)
    _, desafio = pkce()
    url = iniciar(mundo, app, desafio)
    mundo.relogio.agora += 601
    pagina = mundo.cliente.get(url)
    assert pagina.status_code == 400
    assert "venceu" in pagina.text


def test_senha_errada_codigo_errado_e_email_desconhecido_dao_a_mesma_resposta(
    mundo: Mundo,
) -> None:
    app = registrar(mundo)
    _, desafio = pkce()
    url = iniciar(mundo, app, desafio)
    respostas = [
        enviar_login(mundo, url, senha="senha-errada-123"),
        enviar_login(mundo, url, codigo="000000"),
        enviar_login(mundo, url, email="ninguem@exemplo.test"),
    ]
    for r in respostas:
        assert r.status_code == 401
        assert MSG_ERRO in r.text
    assert contar(mundo, "oauth_codigos") == 0


def test_senha_certa_e_codigo_errado_nao_entra_e_codigo_usado_nao_vale_de_novo(
    mundo: Mundo,
) -> None:
    app = registrar(mundo)
    _, desafio = pkce()
    url = iniciar(mundo, app, desafio)
    assert enviar_login(mundo, url, codigo="123456").status_code == 401
    codigo = codigo_do_passo(mundo.pessoa.segredo, passo_de(mundo.relogio.agora))
    ok = enviar_login(mundo, url, codigo=codigo)
    assert ok.status_code == 200
    # o mesmo código do celular num pedido novo: já foi usado
    url2 = iniciar(mundo, app, desafio)
    assert enviar_login(mundo, url2, codigo=codigo).status_code == 401


def test_cinco_erros_travam_o_pedido_mesmo_com_a_senha_certa(mundo: Mundo) -> None:
    app = registrar(mundo)
    _, desafio = pkce()
    url = iniciar(mundo, app, desafio)
    for _ in range(4):
        assert enviar_login(mundo, url, senha="senha-errada-123").status_code == 401
    assert enviar_login(mundo, url, senha="senha-errada-123").status_code == 429
    certo = mundo.cliente.get(url)
    assert certo.status_code == 400
    assert contar(mundo, "oauth_codigos") == 0


def test_pessoa_sem_2fa_ligado_nao_consegue_entrar(mundo: Mundo) -> None:
    mundo.cadastro.criar("joao@exemplo.test", "João Fictício", "leitor", "empresa-ficticia", SENHA)
    app = registrar(mundo)
    _, desafio = pkce()
    url = iniciar(mundo, app, desafio)
    resposta = enviar_login(mundo, url, email="joao@exemplo.test", codigo="123456")
    assert resposta.status_code == 401
    assert contar(mundo, "oauth_codigos") == 0


def test_pessoa_desativada_nao_entra(mundo: Mundo) -> None:
    mundo.cadastro.desativar(EMAIL)
    app = registrar(mundo)
    _, desafio = pkce()
    url = iniciar(mundo, app, desafio)
    assert enviar_login(mundo, url).status_code == 401


def test_codigo_de_recuperacao_tambem_entra(mundo: Mundo) -> None:
    preparo = mundo.cadastro.preparar_totp(EMAIL)
    mundo.cadastro.confirmar_totp(
        EMAIL, codigo_do_passo(preparo.segredo, passo_de(mundo.relogio.agora))
    )
    mundo.relogio.agora += 30
    app = registrar(mundo)
    _, desafio = pkce()
    url = iniciar(mundo, app, desafio)
    resposta = enviar_login(mundo, url, codigo=preparo.codigos_recuperacao[0])
    assert resposta.status_code == 200
    # cada código de recuperação vale uma vez
    url2 = iniciar(mundo, app, desafio)
    assert enviar_login(mundo, url2, codigo=preparo.codigos_recuperacao[0]).status_code == 401


def test_corpo_gigante_no_login_e_recusado(mundo: Mundo) -> None:
    resposta = mundo.cliente.post("/entrar", data={"senha": "x" * 40_000})
    assert resposta.status_code == 413


def test_campos_enormes_no_login_sao_recusados(mundo: Mundo) -> None:
    resposta = mundo.cliente.post("/entrar", data={"pedido": "p" * 500})
    assert resposta.status_code == 400


def test_negar_volta_com_access_denied_e_state(mundo: Mundo) -> None:
    app = registrar(mundo)
    _, desafio = pkce()
    url = iniciar(mundo, app, desafio)
    resposta = enviar_login(mundo, url, acao="negar")
    assert resposta.status_code == 200
    assert "Conexão recusada" in resposta.text
    consulta = parse_qs(urlparse(destino(resposta)).query)
    assert consulta["error"] == ["access_denied"]
    assert consulta["state"] == ["estado-123"]
    assert "code" not in consulta
    assert contar(mundo, "oauth_codigos") == 0
    # o pedido foi gasto: não dá para usar a mesma tela depois
    assert mundo.cliente.get(url).status_code == 400


# --- fluxo completo, códigos e tokens ---


def test_fluxo_completo_com_pkce_devolve_tokens_e_so_guarda_hash(mundo: Mundo) -> None:
    app = registrar(mundo)
    codigo, verificador, state = conectar(mundo, app, state="a b&c=d/é")
    assert state == "a b&c=d/é"  # voltou igual ao enviado
    resposta = pedir_token(mundo, app, codigo, verificador)
    assert resposta.status_code == 200
    assert resposta.headers["cache-control"] == "no-store"
    tokens = resposta.json()
    assert tokens["token_type"] == "Bearer"  # noqa: S105
    assert tokens["expires_in"] == 3600
    assert tokens["scope"] == "dados:ler"
    assert tokens["access_token"] != tokens["refresh_token"]
    guardado = mundo.armazem.carregar_acesso(tokens["access_token"])
    assert guardado is not None
    assert guardado.usuario_id == mundo.pessoa.id
    assert guardado.resource == RESOURCE
    assert (guardado.papel, guardado.sistema) == ("dono", "empresa-ficticia")
    tudo = ""
    for tabela in ("oauth_tokens", "oauth_codigos", "oauth_pedidos", "oauth_clientes"):
        linhas = mundo.admin.execute(f"select t::text from mcp_auth.{tabela} t").fetchall()
        tudo += " ".join(str(linha[0]) for linha in linhas)
    for segredo in (tokens["access_token"], tokens["refresh_token"], codigo):
        assert segredo not in tudo
    assert hashlib.sha256(tokens["access_token"].encode()).hexdigest() in tudo
    assert contar(mundo, "oauth_tokens") == 2


def test_codigo_de_autorizacao_so_vale_uma_vez_e_o_reuso_revoga_os_tokens(mundo: Mundo) -> None:
    app = registrar(mundo)
    codigo, verificador, _ = conectar(mundo, app)
    primeiro = pedir_token(mundo, app, codigo, verificador)
    assert primeiro.status_code == 200
    assert acesso_vale(mundo, primeiro.json()["access_token"])
    segundo = pedir_token(mundo, app, codigo, verificador)
    assert segundo.status_code == 400
    assert segundo.json()["error"] == "invalid_grant"
    assert not acesso_vale(mundo, primeiro.json()["access_token"])
    assert renovar(mundo, app, primeiro.json()["refresh_token"]).status_code == 400


def test_dois_pedidos_ao_mesmo_tempo_com_o_mesmo_codigo_so_um_ganha(mundo: Mundo) -> None:
    app = registrar(mundo)
    codigo, _, _ = conectar(mundo, app)
    portao = threading.Barrier(4)
    resultados: list[object] = []

    def tentar() -> None:
        portao.wait()
        resultados.append(mundo.armazem.trocar_codigo(app["client_id"], codigo))

    fios = [threading.Thread(target=tentar) for _ in range(4)]
    for fio in fios:
        fio.start()
    for fio in fios:
        fio.join()
    assert sum(r is not None for r in resultados) <= 1


def test_verificador_pkce_errado_e_recusado(mundo: Mundo) -> None:
    app = registrar(mundo)
    codigo, _, _ = conectar(mundo, app)
    resposta = pedir_token(mundo, app, codigo, secrets.token_urlsafe(48))
    assert resposta.status_code == 400
    assert resposta.json()["error"] == "invalid_grant"


def test_token_sem_verificador_ou_com_redirect_diferente_e_recusado(mundo: Mundo) -> None:
    app = registrar(mundo)
    codigo, verificador, _ = conectar(mundo, app)
    sem = pedir_token(mundo, app, codigo, verificador, code_verifier=None)
    assert sem.status_code == 400
    outro = pedir_token(mundo, app, codigo, verificador, redirect_uri=REDIRECT + "/outro")
    assert outro.status_code == 400
    sem_redirect = pedir_token(mundo, app, codigo, verificador, redirect_uri=None)
    assert sem_redirect.status_code == 400
    # as recusas acima não gastaram o código
    assert pedir_token(mundo, app, codigo, verificador).status_code == 200


def test_codigo_vence_em_um_minuto(mundo: Mundo) -> None:
    app = registrar(mundo)
    codigo, verificador, _ = conectar(mundo, app)
    mundo.relogio.agora += 61
    resposta = pedir_token(mundo, app, codigo, verificador)
    assert resposta.status_code == 400
    assert resposta.json()["error"] == "invalid_grant"


def test_codigo_de_outro_aplicativo_nao_serve(mundo: Mundo) -> None:
    app = registrar(mundo)
    outro = registrar(mundo, nome="Outro")
    codigo, verificador, _ = conectar(mundo, app)
    resposta = pedir_token(mundo, outro, codigo, verificador)
    assert resposta.status_code == 400
    assert resposta.json()["error"] == "invalid_grant"
    assert pedir_token(mundo, app, codigo, verificador).status_code == 200


def test_token_de_acesso_vale_uma_hora(mundo: Mundo) -> None:
    app = registrar(mundo)
    tokens = tokens_novos(mundo, app)
    mundo.relogio.agora += 3599
    assert acesso_vale(mundo, tokens["access_token"])
    mundo.relogio.agora += 2
    assert not acesso_vale(mundo, tokens["access_token"])


def test_token_inventado_ou_cortado_nao_vale(mundo: Mundo) -> None:
    app = registrar(mundo)
    tokens = tokens_novos(mundo, app)
    assert not acesso_vale(mundo, "inventado")
    assert not acesso_vale(mundo, tokens["access_token"][:-1])
    assert not acesso_vale(mundo, tokens["refresh_token"])  # refresh não serve como acesso


def test_aplicativo_com_segredo_precisa_do_segredo_no_token(mundo: Mundo) -> None:
    app = registrar(mundo, metodo="client_secret_post")
    codigo, verificador, _ = conectar(mundo, app)
    sem = pedir_token(mundo, app, codigo, verificador)
    assert sem.status_code == 401
    errado = pedir_token(mundo, app, codigo, verificador, client_secret="errado")
    assert errado.status_code == 401
    certo = pedir_token(mundo, app, codigo, verificador, client_secret=app["client_secret"])
    assert certo.status_code == 200


def test_aplicativo_com_segredo_basic(mundo: Mundo) -> None:
    app = registrar(mundo, metodo="client_secret_basic")
    codigo, verificador, _ = conectar(mundo, app)
    basico = base64.b64encode(f"{app['client_id']}:{app['client_secret']}".encode()).decode()
    errado = base64.b64encode(f"{app['client_id']}:errado".encode()).decode()
    dados = {
        "grant_type": "authorization_code",
        "code": codigo,
        "code_verifier": verificador,
        "redirect_uri": REDIRECT,
    }
    ruim = mundo.cliente.post("/token", data=dados, headers={"Authorization": f"Basic {errado}"})
    assert ruim.status_code == 401
    bom = mundo.cliente.post("/token", data=dados, headers={"Authorization": f"Basic {basico}"})
    assert bom.status_code == 200
    lixo = mundo.cliente.post("/token", data=dados, headers={"Authorization": "Basic ???"})
    assert lixo.status_code == 401


def test_token_endpoint_aplicativo_desconhecido(mundo: Mundo) -> None:
    resposta = mundo.cliente.post(
        "/token",
        data={"grant_type": "authorization_code", "code": "x", "client_id": "nao-existe"},
    )
    assert resposta.status_code == 401


def test_grant_type_nao_suportado_e_recusado(mundo: Mundo) -> None:
    app = registrar(mundo)
    for grant in ("password", "client_credentials", "urn:ietf:params:oauth:grant-type:jwt-bearer"):
        resposta = mundo.cliente.post(
            "/token", data={"grant_type": grant, "client_id": app["client_id"]}
        )
        assert resposta.status_code == 400
        assert resposta.json()["error"] == "unsupported_grant_type"


def test_armazem_reuso_direto_do_codigo_revoga_a_familia(mundo: Mundo) -> None:
    """Mesmo que o reuso chegue pela corrida (sem passar pela leitura), a família cai."""
    app = registrar(mundo)
    codigo, _, _ = conectar(mundo, app)
    tokens = mundo.armazem.trocar_codigo(app["client_id"], codigo)
    assert tokens is not None
    assert acesso_vale(mundo, tokens.acesso)
    assert mundo.armazem.trocar_codigo(app["client_id"], codigo) is None
    assert not acesso_vale(mundo, tokens.acesso)
    assert mundo.armazem.renovar(app["client_id"], tokens.refresh, ["dados:ler"]) is None


def test_armazem_reuso_direto_do_refresh_revoga_a_familia(mundo: Mundo) -> None:
    app = registrar(mundo)
    primeiros = tokens_novos(mundo, app)
    segundos = mundo.armazem.renovar(app["client_id"], primeiros["refresh_token"], ["dados:ler"])
    assert segundos is not None and acesso_vale(mundo, segundos.acesso)
    assert (
        mundo.armazem.renovar(app["client_id"], primeiros["refresh_token"], ["dados:ler"]) is None
    )
    assert not acesso_vale(mundo, segundos.acesso)
    assert mundo.armazem.renovar(app["client_id"], segundos.refresh, ["dados:ler"]) is None


def test_armazem_limita_as_tentativas_de_um_pedido(mundo: Mundo) -> None:
    app = registrar(mundo)
    _, desafio = pkce()
    pedido = pedido_da_url(iniciar(mundo, app, desafio))
    assert [mundo.armazem.gastar_tentativa(pedido) for _ in range(7)] == [True] * 5 + [False] * 2


# --- renovação rotativa ---


def test_renovacao_gira_os_tokens_e_derruba_o_acesso_antigo(mundo: Mundo) -> None:
    app = registrar(mundo)
    antigos = tokens_novos(mundo, app)
    resposta = renovar(mundo, app, antigos["refresh_token"])
    assert resposta.status_code == 200, resposta.text
    novos = resposta.json()
    assert novos["refresh_token"] != antigos["refresh_token"]
    assert novos["access_token"] != antigos["access_token"]
    assert novos["expires_in"] == 3600
    assert acesso_vale(mundo, novos["access_token"])
    assert not acesso_vale(mundo, antigos["access_token"])


def test_reuso_do_refresh_antigo_revoga_a_cadeia_inteira(mundo: Mundo) -> None:
    app = registrar(mundo)
    primeiros = tokens_novos(mundo, app)
    segundos = renovar(mundo, app, primeiros["refresh_token"]).json()
    terceiros = renovar(mundo, app, segundos["refresh_token"]).json()
    assert acesso_vale(mundo, terceiros["access_token"])
    # alguém apresenta de novo um refresh que já foi trocado
    ataque = renovar(mundo, app, primeiros["refresh_token"])
    assert ataque.status_code == 400
    assert ataque.json()["error"] == "invalid_grant"
    # a família toda caiu, inclusive o que estava em dia
    assert not acesso_vale(mundo, terceiros["access_token"])
    assert renovar(mundo, app, terceiros["refresh_token"]).status_code == 400
    assert renovar(mundo, app, segundos["refresh_token"]).status_code == 400


def test_renovacao_vence_em_trinta_dias(mundo: Mundo) -> None:
    app = registrar(mundo)
    tokens = tokens_novos(mundo, app)
    mundo.relogio.agora += 30 * 24 * 3600 + 1
    resposta = renovar(mundo, app, tokens["refresh_token"])
    assert resposta.status_code == 400
    assert resposta.json()["error"] == "invalid_grant"


def test_renovacao_um_dia_antes_do_fim_ainda_funciona(mundo: Mundo) -> None:
    app = registrar(mundo)
    tokens = tokens_novos(mundo, app)
    mundo.relogio.agora += 29 * 24 * 3600
    assert renovar(mundo, app, tokens["refresh_token"]).status_code == 200


def test_renovacao_por_outro_aplicativo_nao_funciona(mundo: Mundo) -> None:
    app = registrar(mundo)
    outro = registrar(mundo, nome="Outro")
    tokens = tokens_novos(mundo, app)
    resposta = renovar(mundo, outro, tokens["refresh_token"])
    assert resposta.status_code == 400
    assert renovar(mundo, app, tokens["refresh_token"]).status_code == 200


def test_renovacao_nao_aceita_escopo_maior(mundo: Mundo) -> None:
    app = registrar(mundo)
    tokens = tokens_novos(mundo, app)
    resposta = mundo.cliente.post(
        "/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": tokens["refresh_token"],
            "client_id": app["client_id"],
            "scope": "dados:ler admin",
        },
    )
    assert resposta.status_code == 400
    assert resposta.json()["error"] == "invalid_scope"


def test_renovacao_de_pessoa_desativada_recusa_e_derruba_tudo(mundo: Mundo) -> None:
    app = registrar(mundo)
    tokens = tokens_novos(mundo, app)
    mundo.cadastro.desativar(EMAIL)
    assert not acesso_vale(mundo, tokens["access_token"])
    assert renovar(mundo, app, tokens["refresh_token"]).status_code == 400


def test_dois_pedidos_ao_mesmo_tempo_com_o_mesmo_refresh_so_um_ganha(mundo: Mundo) -> None:
    app = registrar(mundo)
    tokens = tokens_novos(mundo, app)
    portao = threading.Barrier(4)
    resultados: list[object] = []

    def tentar() -> None:
        portao.wait()
        resultados.append(
            mundo.armazem.renovar(app["client_id"], tokens["refresh_token"], ["dados:ler"])
        )

    fios = [threading.Thread(target=tentar) for _ in range(4)]
    for fio in fios:
        fio.start()
    for fio in fios:
        fio.join()
    assert sum(r is not None for r in resultados) == 1


# --- revogação ---


def test_revogar_derruba_o_login_inteiro(mundo: Mundo) -> None:
    app = registrar(mundo)
    tokens = tokens_novos(mundo, app)
    resposta = mundo.cliente.post(
        "/revoke", data={"token": tokens["refresh_token"], "client_id": app["client_id"]}
    )
    assert resposta.status_code == 200
    assert not acesso_vale(mundo, tokens["access_token"])
    assert renovar(mundo, app, tokens["refresh_token"]).status_code == 400


def test_revogar_pelo_token_de_acesso_tambem_derruba_a_renovacao(mundo: Mundo) -> None:
    app = registrar(mundo)
    tokens = tokens_novos(mundo, app)
    mundo.cliente.post(
        "/revoke",
        data={
            "token": tokens["access_token"],
            "token_type_hint": "access_token",
            "client_id": app["client_id"],
        },
    )
    assert not acesso_vale(mundo, tokens["access_token"])
    assert renovar(mundo, app, tokens["refresh_token"]).status_code == 400


def test_revogar_token_de_outro_aplicativo_nao_faz_nada(mundo: Mundo) -> None:
    app = registrar(mundo)
    outro = registrar(mundo, nome="Outro")
    tokens = tokens_novos(mundo, app)
    mundo.cliente.post(
        "/revoke", data={"token": tokens["access_token"], "client_id": outro["client_id"]}
    )
    assert acesso_vale(mundo, tokens["access_token"])


def test_revogar_aplicativo_com_segredo_errado_e_recusado(mundo: Mundo) -> None:
    app = registrar(mundo, metodo="client_secret_post")
    codigo, verificador, _ = conectar(mundo, app)
    tokens = pedir_token(mundo, app, codigo, verificador, client_secret=app["client_secret"]).json()
    resposta = mundo.cliente.post(
        "/revoke",
        data={"token": tokens["access_token"], "client_id": app["client_id"], "client_secret": "x"},
    )
    assert resposta.status_code == 401
    assert acesso_vale(mundo, tokens["access_token"])


# --- subida do servidor e permissões do banco ---


def test_servidor_nao_sobe_com_endereco_http_fora_do_localhost(
    config: Config, admin_auto: Conn
) -> None:
    cfg = replace(_config(config), url_base="http://conector.exemplo.test")
    with pytest.raises(ConfigError, match="https|HTTPS"):
        criar_app(cfg)


def test_servidor_nao_sobe_sem_chave_do_2fa(config: Config, admin_auto: Conn) -> None:
    cfg = replace(_config(config), chave_totp="")
    with pytest.raises(TotpError):
        criar_app(cfg)


def test_servidor_nao_sobe_sem_senha_da_role_de_auth(config: Config, admin_auto: Conn) -> None:
    cfg = replace(_config(config), auth_senha="")
    with pytest.raises(ConfigError):
        criar_app(cfg)


def test_role_de_auth_nao_apaga_nada_e_config_nao_enxerga_o_oauth(
    mundo: Mundo, config: Config
) -> None:
    for tabela in ("oauth_clientes", "oauth_pedidos", "oauth_codigos", "oauth_tokens"):
        for privilegio, esperado in (("DELETE", False), ("TRUNCATE", False), ("UPDATE", True)):
            linha = mundo.admin.execute(
                "select has_table_privilege('atend_auth', %s, %s)",
                (f"mcp_auth.{tabela}", privilegio),
            ).fetchone()
            assert linha == (esperado,), (tabela, privilegio)
        for papel in ("atend_config", "atend_registro", "atend_relatorio"):
            linha = mundo.admin.execute(
                "select has_table_privilege(%s, %s, 'SELECT')", (papel, f"mcp_auth.{tabela}")
            ).fetchone()
            assert linha == (False,), (tabela, papel)


# --- correções da revisão de segurança ---


def _falhar_login(mundo: Mundo, app: dict[str, Any], email: str = EMAIL, vezes: int = 1) -> int:
    """Erra a senha `vezes` vezes, cada uma num pedido novo. Devolve o último status."""
    status = 0
    for _ in range(vezes):
        _, desafio = pkce()
        url = iniciar(mundo, app, desafio)
        status = enviar_login(mundo, url, email=email, senha="senha-errada-123").status_code
    return status


def test_cinco_falhas_do_mesmo_email_bloqueiam_mesmo_com_pedidos_novos(mundo: Mundo) -> None:
    app = registrar(mundo)
    assert _falhar_login(mundo, app, vezes=5) == 401
    _, desafio = pkce()
    url = iniciar(mundo, app, desafio)
    bloqueado = enviar_login(mundo, url)  # agora com a senha e o código certos
    assert bloqueado.status_code == 429
    assert "Tentativas demais" in bloqueado.text
    assert contar(mundo, "oauth_codigos") == 0


def test_bloqueio_vale_para_email_que_nao_existe_com_a_mesma_resposta(mundo: Mundo) -> None:
    app = registrar(mundo)
    assert _falhar_login(mundo, app, "ninguem@exemplo.test", vezes=5) == 401
    _, desafio = pkce()
    url = iniciar(mundo, app, desafio)
    assert enviar_login(mundo, url, email="ninguem@exemplo.test").status_code == 429


def test_bloqueio_passa_depois_de_quinze_minutos(mundo: Mundo) -> None:
    app = registrar(mundo)
    _falhar_login(mundo, app, vezes=5)
    mundo.relogio.agora += 15 * 60 + 1
    _, desafio = pkce()
    url = iniciar(mundo, app, desafio)
    assert enviar_login(mundo, url).status_code == 200


def test_bloqueio_de_um_email_nao_atrapalha_outra_pessoa(mundo: Mundo) -> None:
    outra = _criar_pessoa(mundo.cadastro, mundo.relogio, "joao@exemplo.test")
    app = registrar(mundo)
    _falhar_login(mundo, app, vezes=5)
    _, desafio = pkce()
    url = iniciar(mundo, app, desafio)
    mundo.pessoa = outra
    assert enviar_login(mundo, url, email="joao@exemplo.test").status_code == 200


def test_vinte_falhas_da_mesma_origem_bloqueiam_ate_emails_novos(mundo: Mundo) -> None:
    app = registrar(mundo)
    for i in range(20):
        _falhar_login(mundo, app, f"pessoa{i}@exemplo.test")
    _, desafio = pkce()
    url = iniciar(mundo, app, desafio)
    assert enviar_login(mundo, url, email="outra@exemplo.test").status_code == 429


def test_login_certo_zera_a_contagem_de_falhas_do_email(mundo: Mundo) -> None:
    app = registrar(mundo)
    _falhar_login(mundo, app, vezes=4)
    conectar(mundo, app)
    assert _falhar_login(mundo, app, vezes=4) == 401


def _reiniciar_conector(mundo: Mundo) -> None:
    """Sobe um servidor novo (memória vazia) sobre o mesmo banco, como depois de um reinício."""
    novo = TestClient(
        criar_app(mundo.config, mundo.relogio, mundo.cadastro),
        base_url=ISSUER,
        follow_redirects=False,
    )
    novo.__enter__()
    mundo.cliente = novo


def _linhas_de_seguranca(mundo: Mundo) -> list[tuple[str, str]]:
    linhas = mundo.admin.execute("select tipo, canal from mcp_log.seguranca order by id")
    return [(str(t), str(c)) for t, c in linhas.fetchall()]


def test_bloqueio_continua_depois_de_reiniciar_o_conector(mundo: Mundo) -> None:
    app = registrar(mundo)
    assert _falhar_login(mundo, app, vezes=5) == 401
    _reiniciar_conector(mundo)
    _, desafio = pkce()
    url = iniciar(mundo, app, desafio)
    bloqueado = enviar_login(mundo, url)  # senha e código certos
    assert bloqueado.status_code == 429
    assert contar(mundo, "oauth_codigos") == 0


def test_bloqueio_diz_quanto_esperar_e_nao_conta_a_tentativa_barrada(mundo: Mundo) -> None:
    app = registrar(mundo)
    _falhar_login(mundo, app, vezes=5)
    _, desafio = pkce()
    url = iniciar(mundo, app, desafio)
    bloqueado = enviar_login(mundo, url)
    assert bloqueado.status_code == 429
    assert "minuto" in bloqueado.text
    assert 0 < int(bloqueado.headers["Retry-After"]) <= 15 * 60
    mundo.relogio.agora += 12 * 60
    assert enviar_login(mundo, iniciar(mundo, app, desafio)).status_code == 429
    mundo.relogio.agora += 2 * 60
    # Passou o bloqueio: o login vai até o fim (confirmação e volta ao aplicativo com o código).
    liberado = enviar_login(mundo, iniciar(mundo, app, desafio))
    assert liberado.status_code == 200
    assert "code=" in liberado.text


def test_bloqueio_tem_a_mesma_resposta_para_email_que_existe_e_que_nao_existe(
    mundo: Mundo,
) -> None:
    app = registrar(mundo)
    _falhar_login(mundo, app, EMAIL, vezes=5)
    _falhar_login(mundo, app, "ninguem@exemplo.test", vezes=5)
    respostas = []
    for email in (EMAIL, "ninguem@exemplo.test"):
        _, desafio = pkce()
        resposta = enviar_login(mundo, iniciar(mundo, app, desafio), email=email)
        texto = re.sub(r"\d+ minuto", "N minuto", resposta.text)
        respostas.append((resposta.status_code, re.sub(r'nonce="[^"]+"', "", texto)))
    assert respostas[0][0] == respostas[1][0] == 429
    assert respostas[0][1] == respostas[1][1]


def test_erro_so_no_codigo_do_celular_ou_na_recuperacao_tambem_conta(mundo: Mundo) -> None:
    app = registrar(mundo)
    for codigo in ("123456", "123456", "ABCDEFGHJK", "ABCDEFGHJK", "654321"):
        _, desafio = pkce()
        url = iniciar(mundo, app, desafio)
        assert enviar_login(mundo, url, codigo=codigo).status_code == 401
    _, desafio = pkce()
    assert enviar_login(mundo, iniciar(mundo, app, desafio)).status_code == 429
    fatores = mundo.admin.execute(
        "select distinct fator from mcp_log.seguranca where tipo = 'falha_login'"
    ).fetchall()
    assert fatores == [("segundo_fator",)]


def test_login_registra_falha_bloqueio_e_entrada_sem_dados_sensiveis(mundo: Mundo) -> None:
    app = registrar(mundo)
    _falhar_login(mundo, app, vezes=5)
    _, desafio = pkce()
    enviar_login(mundo, iniciar(mundo, app, desafio))
    assert _linhas_de_seguranca(mundo) == [
        *[("falha_login", "oauth")] * 5,
        ("bloqueio", "oauth"),
        ("tentativa_bloqueada", "oauth"),
    ]
    tudo = " ".join(
        str(linha[0]) for linha in mundo.admin.execute("select t::text from mcp_log.seguranca t")
    )
    assert EMAIL not in tudo
    assert "senha-errada-123" not in tudo
    assert SENHA not in tudo
    conhecida = mundo.admin.execute(
        "select usuario_id from mcp_log.seguranca where tipo = 'falha_login'"
    ).fetchall()
    assert conhecida == [(None,)] * 5  # senha errada: ainda não se sabe quem é
    eventos = Bloqueio(mundo.config, mundo.relogio).bloqueios_recentes()
    assert [e.pessoa for e in eventos] == [EMAIL, EMAIL]


def test_login_certo_registra_entrada(mundo: Mundo) -> None:
    app = registrar(mundo)
    conectar(mundo, app)
    assert _linhas_de_seguranca(mundo) == [("login_ok", "oauth")]


def test_sem_banco_para_conferir_as_tentativas_o_login_e_recusado(
    mundo: Mundo, monkeypatch: pytest.MonkeyPatch
) -> None:
    def quebrar(*_: object, **__: object) -> None:
        raise psycopg.OperationalError("banco fora do ar")

    app = registrar(mundo)
    _, desafio = pkce()
    url = iniciar(mundo, app, desafio)
    monkeypatch.setattr(Bloqueio, "verificar", quebrar)
    resposta = enviar_login(mundo, url)
    assert resposta.status_code == 503
    assert "banco fora do ar" not in resposta.text
    assert contar(mundo, "oauth_codigos") == 0


def test_registro_tem_limite_por_origem_e_volta_depois_de_uma_hora(mundo: Mundo) -> None:
    for _ in range(30):
        registrar(mundo)
    resposta = mundo.cliente.post("/register", json={"redirect_uris": [REDIRECT]})
    assert resposta.status_code == 429
    mundo.relogio.agora += 3601
    registrar(mundo)


def test_pedidos_pendentes_por_aplicativo_tem_teto(mundo: Mundo) -> None:
    app = registrar(mundo)
    for _ in range(20):
        iniciar(mundo, app, pkce()[1])
    resposta = mundo.cliente.get("/authorize", params=parametros(app, pkce()[1]))
    assert _erro_no_retorno(resposta)["error"] == ["temporarily_unavailable"]
    assert contar(mundo, "oauth_pedidos") == 20
    mundo.relogio.agora += 601  # os pedidos vencem e o teto libera
    iniciar(mundo, app, pkce()[1])


def test_state_gigante_e_recusado(mundo: Mundo) -> None:
    app = registrar(mundo)
    resposta = mundo.cliente.get("/authorize", params=parametros(app, pkce()[1], state="a" * 513))
    assert _erro_no_retorno(resposta)["error"] == ["invalid_request"]
    assert contar(mundo, "oauth_pedidos") == 0
    iniciar(mundo, app, pkce()[1], state="a" * 512)


def test_corpos_grandes_sao_recusados_no_registro_e_no_token(mundo: Mundo) -> None:
    grande = {"redirect_uris": [REDIRECT], "client_name": "x", "contacts": ["a" * 40_000]}
    assert mundo.cliente.post("/register", json=grande).status_code == 413
    assert mundo.cliente.post("/token", data={"code": "a" * 20_000}).status_code == 413


def test_csrf_com_letras_fora_do_ascii_da_erro_normal_e_nao_500(mundo: Mundo) -> None:
    app = registrar(mundo)
    url = iniciar(mundo, app, pkce()[1])
    mundo.cliente.get(url)
    resposta = mundo.cliente.post(
        "/entrar",
        data={
            "pedido": pedido_da_url(url),
            "csrf": "é",
            "email": EMAIL,
            "senha": SENHA,
            "codigo": "123456",
            "acao": "entrar",
        },
    )
    assert resposta.status_code == 403


def test_lista_de_sites_de_retorno_limita_o_registro(mundo: Mundo) -> None:
    hosts = ("claude.ai",)
    assert redirect_valido("https://claude.ai/api/mcp/auth_callback", hosts)
    assert not redirect_valido("https://atacante.example/cb", hosts)
    assert not redirect_valido("https://claude.ai.atacante.example/cb", hosts)
    assert redirect_valido("http://localhost:5555/cb", hosts)  # localhost sempre vale
    cfg = replace(mundo.config, hosts_retorno=hosts)
    app = criar_app(cfg, mundo.relogio, mundo.cadastro)
    with TestClient(app, base_url=ISSUER, follow_redirects=False) as cliente:
        recusa = cliente.post("/register", json={"redirect_uris": ["https://atacante.example/cb"]})
        assert recusa.status_code == 400
        ok = cliente.post("/register", json={"redirect_uris": ["https://claude.ai/cb"]})
        assert ok.status_code == 201


def test_tela_avisa_que_o_nome_nao_e_verificado_e_mostra_o_site_de_destino(
    mundo: Mundo,
) -> None:
    app = registrar(mundo, redirect="https://atacante.example/cb", nome="Claude")
    _, desafio = pkce()
    url = iniciar(mundo, app, desafio, redirect_uri="https://atacante.example/cb")
    texto = mundo.cliente.get(url).text
    assert '<strong class="destino">atacante.example</strong>' in texto
    assert "não é verificado" in texto


def test_trocar_o_2fa_ou_desativar_derruba_os_logins_e_nao_voltam_depois(mundo: Mundo) -> None:
    app = registrar(mundo)
    tokens = tokens_novos(mundo, app)
    assert acesso_vale(mundo, tokens["access_token"])
    preparo = mundo.cadastro.preparar_totp(EMAIL)
    assert not acesso_vale(mundo, tokens["access_token"])
    codigo = codigo_do_passo(preparo.segredo, passo_de(mundo.relogio.agora))
    assert mundo.cadastro.confirmar_totp(EMAIL, codigo)  # 2FA ligado de novo
    assert not acesso_vale(mundo, tokens["access_token"])  # e o token antigo continua morto
    assert renovar(mundo, app, tokens["refresh_token"]).status_code == 400

    mundo.pessoa = Pessoa(mundo.pessoa.id, preparo.segredo)
    mundo.relogio.agora += 30
    novos = tokens_novos(mundo, app)
    assert acesso_vale(mundo, novos["access_token"])
    mundo.cadastro.desativar(EMAIL)
    assert not acesso_vale(mundo, novos["access_token"])
    assert not mundo.admin.execute(
        "select 1 from mcp_auth.oauth_tokens where revogado_em is null"
    ).fetchall()
