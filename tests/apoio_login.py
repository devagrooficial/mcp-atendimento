"""Ajudas dos testes do modo internet: servidor HTTP de verdade com login, e o login pela tela.

Só dados fictícios (@exemplo.test) e só o banco de teste. O servidor roda numa thread deste
processo (porta livre em 127.0.0.1) e usa um relógio que o teste controla.
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
import re
import secrets
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from email.message import Message
from typing import Any

import uvicorn
from conversas_ficticias import NUMERO, gerar

from apoio_totp import CHAVE_TESTE
from mcp_atendimento.avisos import ler_aviso
from mcp_atendimento.cofre import Cofre
from mcp_atendimento.config import Config
from mcp_atendimento.conversas import Conversas
from mcp_atendimento.servidor import criar_app_http
from mcp_atendimento.sistema import carregar_sistema
from mcp_atendimento.totp import codigo_do_passo, passo_de
from mcp_atendimento.usuarios import CadastroUsuarios

REDIRECT = "http://localhost:3000/callback"
SENHA = "senha-ficticia-123"
SISTEMA = "empresa-ficticia"
CHAVE_DO_APP = "FICTICIA-chave-dos-testes"
TABELAS_LOGIN = (
    "mcp_auth.oauth_tokens, mcp_auth.oauth_codigos, mcp_auth.oauth_pedidos, "
    "mcp_auth.oauth_clientes, mcp_auth.codigos_recuperacao, mcp_auth.links, "
    "mcp_auth.usuarios, "
    "mcp_log.seguranca"
)


def ligar_whatsapp(config: Config) -> None:
    Cofre(config).ligar("ficticia", {"numero_id": NUMERO, "segredo_do_app": CHAVE_DO_APP}, 1)


def semear(config: Config) -> None:
    """Dois meses de conversas inventadas, pelo mesmo leitor de avisos do webhook."""
    achados = [m for a in gerar(time.time()) for m in ler_aviso(json.dumps(a).encode(), NUMERO)]
    ligacao = Cofre(config).ligacao()
    assert ligacao is not None
    Conversas(config).guardar(ligacao.numero_hash, achados, 90)


class Relogio:
    def __init__(self) -> None:
        self.agora = time.time()

    def __call__(self) -> float:
        return self.agora


@dataclass
class Pessoa:
    email: str
    papel: str
    segredo: str
    id: int
    recuperacao: tuple[str, ...] = ()


def criar_pessoa(
    cadastro: CadastroUsuarios,
    relogio: Relogio,
    email: str,
    papel: str = "dono",
    sistema: str = SISTEMA,
) -> Pessoa:
    cadastro.criar(email, "Pessoa Fictícia", papel, sistema, SENHA)
    preparo = cadastro.preparar_totp(email)
    codigo = codigo_do_passo(preparo.segredo, passo_de(relogio.agora))
    assert cadastro.confirmar_totp(email, codigo)
    relogio.agora += 30
    usuario_id = next(u.id for u in cadastro.listar() if u.email == email)
    return Pessoa(email, papel, preparo.segredo, usuario_id, preparo.codigos_recuperacao)


def codigo_celular(pessoa: Pessoa, relogio: Relogio) -> str:
    """O código que o app do celular mostra agora; avança o relógio para o próximo."""
    codigo = codigo_do_passo(pessoa.segredo, passo_de(relogio.agora))
    relogio.agora += 30
    return codigo


def porta_livre() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def config_http(config: Config, porta: int) -> Config:
    return replace(
        config,
        chave_totp=CHAVE_TESTE,
        url_base="",
        http_host="127.0.0.1",
        http_porta=porta,
        cache_segundos=0,
        usuario_dev=f"dev-{uuid.uuid4().hex[:8]}@exemplo.test",
    )


@dataclass
class ServidorLogin:
    config: Config
    relogio: Relogio
    cadastro: CadastroUsuarios

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.config.http_porta}"

    @property
    def mcp(self) -> str:
        return self.base + "/mcp"


@contextmanager
def servidor_com_login(
    config: Config, relogio: Relogio | None = None, **extras: Any
) -> Iterator[ServidorLogin]:
    """Sobe o conector HTTP com login numa thread; derruba ao sair."""
    relogio = relogio or Relogio()
    porta = porta_livre()
    cfg = config_http(config, porta)
    cadastro = CadastroUsuarios(cfg, relogio)
    app = criar_app_http(cfg, carregar_sistema(), relogio=relogio, cadastro=cadastro, **extras)
    servidor = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=porta, log_config=None))
    fio = threading.Thread(target=servidor.run, daemon=True)
    fio.start()
    limite = time.monotonic() + 20
    while not servidor.started:
        if time.monotonic() > limite or not fio.is_alive():
            raise RuntimeError("O servidor de teste não subiu.")
        time.sleep(0.05)
    try:
        yield ServidorLogin(cfg, relogio, cadastro)
    finally:
        servidor.should_exit = True
        fio.join(timeout=15)


# --- navegador de mentira (sem seguir redirecionamentos) ---


class _SemRedirecionar(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


_abridor = urllib.request.build_opener(_SemRedirecionar)


@dataclass
class Resposta:
    status: int
    cabecalhos: Message
    corpo: str

    @property
    def local(self) -> str:
        return self.cabecalhos.get("Location", "")


def pedir(
    url: str,
    *,
    metodo: str = "GET",
    dados: dict[str, str] | None = None,
    corpo_json: bytes | None = None,
    cabecalhos: dict[str, str] | None = None,
) -> Resposta:
    corpo: bytes | None = None
    cab = dict(cabecalhos or {})
    if dados is not None:
        corpo = urllib.parse.urlencode(dados).encode()
        cab["Content-Type"] = "application/x-www-form-urlencoded"
    if corpo_json is not None:
        corpo = corpo_json
        cab["Content-Type"] = "application/json"
    pedido = urllib.request.Request(url, data=corpo, method=metodo, headers=cab)  # noqa: S310
    try:
        with _abridor.open(pedido, timeout=15) as r:
            return Resposta(r.status, r.headers, r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as erro:
        return Resposta(erro.code, erro.headers, erro.read().decode("utf-8", "replace"))


def destino_da_pagina(resposta: Resposta) -> str:
    """O endereço de volta ao aplicativo que a página de "Conectado" ou "recusada" oferece."""
    achado = re.search(r'id="seguir" href="([^"]+)"', resposta.corpo)
    assert achado, resposta.corpo
    return html.unescape(achado.group(1))


def entrar_pela_tela(
    url_login: str, email: str, senha: str, codigo: str, *, acao: str = "entrar"
) -> Resposta:
    """Abre a tela de login, preenche como uma pessoa, envia e, se entrou, clica em Autorizar.

    Devolve a página final ("Conectado" ou "Conexão recusada") ou a de erro."""
    base = url_login.split("/entrar", 1)[0]
    pagina = pedir(url_login)
    achado = re.search(r'name="csrf" value="([^"]+)"', pagina.corpo)
    assert achado, "a tela não trouxe o campo CSRF"
    cookie = pagina.cabecalhos.get("Set-Cookie", "").split(";", 1)[0]
    pedido = urllib.parse.parse_qs(urllib.parse.urlparse(url_login).query)["pedido"][0]
    passo1 = pedir(
        base + "/entrar",
        metodo="POST",
        dados={
            "pedido": pedido,
            "csrf": achado.group(1),
            "email": email,
            "senha": senha,
            "codigo": codigo,
            "acao": acao,
        },
        cabecalhos={"Cookie": cookie},
    )
    if acao != "entrar" or passo1.status != 200:
        return passo1
    csrf2 = re.search(r'name="csrf" value="([^"]+)"', passo1.corpo)
    assert csrf2, "a tela de confirmação não trouxe o campo CSRF"
    cookie2 = passo1.cabecalhos.get("Set-Cookie", "").split(";", 1)[0]
    return pedir(
        base + "/entrar",
        metodo="POST",
        dados={"pedido": pedido, "csrf": csrf2.group(1), "acao": "autorizar"},
        cabecalhos={"Cookie": cookie2},
    )


def pkce() -> tuple[str, str]:
    verificador = secrets.token_urlsafe(48)
    desafio = base64.urlsafe_b64encode(hashlib.sha256(verificador.encode()).digest())
    return verificador, desafio.decode().rstrip("=")


def registrar_aplicativo(base: str) -> dict[str, Any]:
    corpo = {
        "redirect_uris": [REDIRECT],
        "client_name": "Aplicativo de Teste",
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
    }
    resposta = pedir(base + "/register", metodo="POST", corpo_json=json.dumps(corpo).encode())
    assert resposta.status == 201, resposta.corpo
    return dict(json.loads(resposta.corpo))


def login_manual(base: str, pessoa: Pessoa, codigo: str) -> dict[str, Any]:
    """OAuth completo por HTTP puro. Devolve a resposta do /token (access_token, refresh_token)."""
    app = registrar_aplicativo(base)
    verificador, desafio = pkce()
    consulta = {
        "response_type": "code",
        "client_id": app["client_id"],
        "redirect_uri": REDIRECT,
        "code_challenge": desafio,
        "code_challenge_method": "S256",
        "state": "estado-123",
        "resource": base + "/mcp",
        "scope": "dados:ler",
    }
    passo = pedir(base + "/authorize?" + urllib.parse.urlencode(consulta))
    assert passo.status == 302, passo.corpo
    voltou = entrar_pela_tela(passo.local, pessoa.email, SENHA, codigo)
    assert voltou.status == 200, voltou.corpo
    retorno = urllib.parse.parse_qs(urllib.parse.urlparse(destino_da_pagina(voltou)).query)
    assert retorno["state"] == ["estado-123"]
    token = pedir(
        base + "/token",
        metodo="POST",
        dados={
            "grant_type": "authorization_code",
            "code": retorno["code"][0],
            "code_verifier": verificador,
            "redirect_uri": REDIRECT,
            "client_id": app["client_id"],
        },
    )
    assert token.status == 200, token.corpo
    return {**json.loads(token.corpo), "client_id": app["client_id"]}


def abridor_de_login(
    pessoa: Pessoa, relogio: Relogio, erros: list[str], *, senha: str = SENHA
) -> Callable[[str], Any]:
    """Função `open_url` do cliente do SDK: faz o login pela tela, como a pessoa faria."""

    def fluxo(inicio: str) -> None:
        try:
            passo1 = pedir(inicio)  # endereço local do cliente, que leva ao /authorize
            passo2 = pedir(passo1.local)  # /authorize do conector
            passo3 = entrar_pela_tela(
                passo2.local, pessoa.email, senha, codigo_celular(pessoa, relogio)
            )
            assert passo3.status == 200, f"login recusado ({passo3.status})"
            pedir(destino_da_pagina(passo3))  # volta para o cliente com o código
        except Exception as erro:  # a falha aparece no teste que chamou
            erros.append(f"{type(erro).__name__}: {erro}")

    async def abrir(url: str) -> None:
        threading.Thread(target=fluxo, args=(url,), daemon=True).start()

    return abrir
