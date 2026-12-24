"""Ataques ao login, ao /mcp e à configuração: todos precisam ser barrados e ficar registrados.

Cada teste age como um invasor contra um servidor HTTP de verdade (numa thread, só em 127.0.0.1,
só dados fictícios) e confere três coisas: o ataque foi barrado, nada foi entregue (nem código,
nem token, nem dados) e o ataque ficou registrado em `mcp_log.seguranca`.
"""

from __future__ import annotations

import io
import json
import re
import urllib.parse
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import anyio.to_thread
import psycopg
import pytest
from mcp import Client
from mcp.client.oauth import BearerAuth

from apoio_login import (
    REDIRECT,
    SENHA,
    TABELAS_LOGIN,
    Pessoa,
    Resposta,
    ServidorLogin,
    codigo_celular,
    criar_pessoa,
    destino_da_pagina,
    entrar_pela_tela,
    login_manual,
    pedir,
    pkce,
    registrar_aplicativo,
    servidor_com_login,
)
from apoio_totp import CHAVE_TESTE
from mcp_atendimento import seguranca
from mcp_atendimento.banco import _conectar_admin
from mcp_atendimento.config import Config, ambiente
from mcp_atendimento.seguranca import RegistroSeguranca, VigiaSeguranca, classificar
from mcp_atendimento.sistema import ROTULOS, carregar_sistema
from mcp_atendimento.totp import codigo_do_passo, passo_de
from mcp_atendimento.usuarios import UsuarioError

Conn = psycopg.Connection[tuple[object, ...]]
RAIZ = Path(__file__).resolve().parent.parent


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
def admin_login(banco_teste: str) -> Iterator[Conn]:
    with _conectar_admin(ambiente(), banco_teste) as conn:
        conn.autocommit = True
        conn.execute(f"truncate {TABELAS_LOGIN} restart identity")
        yield conn
        conn.execute("delete from mcp_log.consultas where usuario like '%@exemplo.test'")
        conn.execute(f"truncate {TABELAS_LOGIN} restart identity")


@pytest.fixture
def mundo(config: Config, admin_login: Conn) -> Iterator[ServidorLogin]:
    with servidor_com_login(config) as servidor:
        yield servidor


def _email() -> str:
    return f"{uuid.uuid4().hex[:8]}@exemplo.test"


# --- o log de segurança ---


def _ataques(admin: Conn) -> list[str]:
    linhas = admin.execute(
        "select ataque from mcp_log.seguranca where tipo = 'ataque_barrado' order by id"
    ).fetchall()
    return [str(linha[0]) for linha in linhas]


def _tipos(admin: Conn, tipo: str) -> list[tuple[str, str | None]]:
    linhas = admin.execute(
        "select canal, fator from mcp_log.seguranca where tipo = %s order by id", (tipo,)
    ).fetchall()
    return [(str(c), None if f is None else str(f)) for c, f in linhas]


def _registrado(admin: Conn, ataque: str) -> None:
    assert ataque in _ataques(admin), f"o ataque '{ataque}' não ficou no log de segurança"


# --- o fluxo OAuth, passo a passo, para o invasor mexer em cada peça ---


def _consulta(base: str, app: dict[str, Any], desafio: str, **muda: str | None) -> dict[str, str]:
    consulta: dict[str, str | None] = {
        "response_type": "code",
        "client_id": app["client_id"],
        "redirect_uri": REDIRECT,
        "code_challenge": desafio,
        "code_challenge_method": "S256",
        "state": "estado-do-ataque",
        "resource": base + "/mcp",
        "scope": "dados:ler",
    }
    consulta.update(muda)
    return {k: v for k, v in consulta.items() if v is not None}


def _authorize(base: str, app: dict[str, Any], desafio: str, **muda: str | None) -> Resposta:
    texto = urllib.parse.urlencode(_consulta(base, app, desafio, **muda))
    return pedir(base + "/authorize?" + texto)


def _retorno(resposta: Resposta) -> dict[str, list[str]]:
    """Os parâmetros da volta ao aplicativo: do redirecionamento ou da página "Conectado"."""
    destino = resposta.local if resposta.status in (302, 303) else destino_da_pagina(resposta)
    return urllib.parse.parse_qs(urllib.parse.urlparse(destino).query)


def _conectou(resposta: Resposta) -> bool:
    return resposta.status == 200 and "code" in _retorno(resposta)


def _conectar(mundo: ServidorLogin, pessoa: Pessoa, app: dict[str, Any]) -> tuple[str, str]:
    """Faz o login de verdade e devolve (código de autorização, verificador PKCE)."""
    verificador, desafio = pkce()
    passo = _authorize(mundo.base, app, desafio)
    assert passo.status == 302, passo.corpo
    voltou = entrar_pela_tela(
        passo.local, pessoa.email, SENHA, codigo_celular(pessoa, mundo.relogio)
    )
    assert _conectou(voltou), voltou.corpo
    return _retorno(voltou)["code"][0], verificador


def _token(
    mundo: ServidorLogin, app: dict[str, Any], codigo: str, verificador: str, **muda: str
) -> Resposta:
    dados = {
        "grant_type": "authorization_code",
        "code": codigo,
        "code_verifier": verificador,
        "redirect_uri": REDIRECT,
        "client_id": app["client_id"],
    }
    dados.update(muda)
    return pedir(mundo.base + "/token", metodo="POST", dados=dados)


def _renovar(mundo: ServidorLogin, app_id: str, refresh: str) -> Resposta:
    return pedir(
        mundo.base + "/token",
        metodo="POST",
        dados={"grant_type": "refresh_token", "refresh_token": refresh, "client_id": app_id},
    )


def _mcp(mundo: ServidorLogin, bearer: str | None, **cabecalhos: str) -> Resposta:
    envio = {"Accept": "application/json, text/event-stream", **cabecalhos}
    if bearer is not None:
        envio["Authorization"] = f"Bearer {bearer}"
    return pedir(
        mundo.mcp,
        metodo="POST",
        corpo_json=b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}',
        cabecalhos=envio,
    )


def _tela(url: str) -> tuple[str, str, str]:
    """Abre a tela de login: (pedido, campo csrf, cookie)."""
    pagina = pedir(url)
    csrf = re.search(r'name="csrf" value="([^"]+)"', pagina.corpo)
    assert csrf is not None
    cookie = pagina.cabecalhos.get("Set-Cookie", "").split(";", 1)[0]
    pedido = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)["pedido"][0]
    return pedido, csrf.group(1), cookie


def _pessoa(mundo: ServidorLogin, papel: str = "dono", sistema: str | None = None) -> Pessoa:
    if sistema is None:
        return criar_pessoa(mundo.cadastro, mundo.relogio, _email(), papel)
    return criar_pessoa(mundo.cadastro, mundo.relogio, _email(), papel, sistema)


def _tokens(mundo: ServidorLogin, pessoa: Pessoa) -> dict[str, Any]:
    return login_manual(mundo.base, pessoa, codigo_celular(pessoa, mundo.relogio))


# === 1. /authorize: o pedido de entrada ===


def test_01_sem_pkce_e_barrado(mundo: ServidorLogin, admin_login: Conn) -> None:
    app = registrar_aplicativo(mundo.base)
    resposta = _authorize(mundo.base, app, "", code_challenge=None, code_challenge_method=None)
    assert resposta.status == 302
    assert _retorno(resposta)["error"] == ["invalid_request"]
    assert "code" not in _retorno(resposta) and "/entrar" not in resposta.local
    _registrado(admin_login, "authorize:invalid_request")


def test_02_pkce_plain_e_barrado(mundo: ServidorLogin, admin_login: Conn) -> None:
    app = registrar_aplicativo(mundo.base)
    verificador, _ = pkce()
    resposta = _authorize(mundo.base, app, verificador, code_challenge_method="plain")
    assert resposta.status == 302
    assert "error" in _retorno(resposta) and "/entrar" not in resposta.local
    _registrado(admin_login, "authorize:invalid_request")


def test_03_state_ausente_e_barrado(mundo: ServidorLogin, admin_login: Conn) -> None:
    app = registrar_aplicativo(mundo.base)
    _, desafio = pkce()
    resposta = _authorize(mundo.base, app, desafio, state=None)
    assert resposta.status == 302 and "/entrar" not in resposta.local
    assert _retorno(resposta)["error"] == ["invalid_request"]
    _registrado(admin_login, "authorize:invalid_request")


def test_04_redirect_uri_diferente_nao_redireciona_para_o_invasor(
    mundo: ServidorLogin, admin_login: Conn
) -> None:
    app = registrar_aplicativo(mundo.base)
    _, desafio = pkce()
    for destino in ("https://invasor.example/roubar", REDIRECT + "/../outra", REDIRECT + "x"):
        resposta = _authorize(mundo.base, app, desafio, redirect_uri=destino)
        assert resposta.status == 400, destino
        assert "invasor.example" not in resposta.local and "/entrar" not in resposta.local
    _registrado(admin_login, "authorize:invalid_request")


def test_05_resource_de_outro_servidor_e_barrado(mundo: ServidorLogin, admin_login: Conn) -> None:
    app = registrar_aplicativo(mundo.base)
    _, desafio = pkce()
    resposta = _authorize(mundo.base, app, desafio, resource="https://outro.example/mcp")
    assert resposta.status == 302 and _retorno(resposta)["error"] == ["invalid_target"]
    _registrado(admin_login, "authorize:invalid_target")


# === 2. /token: trocar o código por token ===


def test_06_verifier_errado_nao_entrega_token(mundo: ServidorLogin, admin_login: Conn) -> None:
    pessoa = _pessoa(mundo)
    app = registrar_aplicativo(mundo.base)
    codigo, _ = _conectar(mundo, pessoa, app)
    resposta = _token(mundo, app, codigo, pkce()[0])
    assert resposta.status == 400 and "access_token" not in resposta.corpo
    _registrado(admin_login, "token:invalid_grant")


def test_07_redirect_uri_diferente_no_token_nao_entrega_token(
    mundo: ServidorLogin, admin_login: Conn
) -> None:
    pessoa = _pessoa(mundo)
    app = registrar_aplicativo(mundo.base)
    codigo, verificador = _conectar(mundo, pessoa, app)
    resposta = _token(mundo, app, codigo, verificador, redirect_uri="http://localhost:3000/outro")
    assert resposta.status == 400 and "access_token" not in resposta.corpo
    _registrado(admin_login, "token:invalid_request")


def test_08_codigo_reutilizado_derruba_o_login_inteiro(
    mundo: ServidorLogin, admin_login: Conn
) -> None:
    pessoa = _pessoa(mundo)
    app = registrar_aplicativo(mundo.base)
    codigo, verificador = _conectar(mundo, pessoa, app)
    primeiro = _token(mundo, app, codigo, verificador)
    assert primeiro.status == 200
    acesso = json.loads(primeiro.corpo)["access_token"]
    assert _mcp(mundo, acesso).status != 401
    segundo = _token(mundo, app, codigo, verificador)
    assert segundo.status == 400 and "access_token" not in segundo.corpo
    assert _mcp(mundo, acesso).status == 401, "o reuso precisa revogar o que o código gerou"
    _registrado(admin_login, "reuso_codigo")
    _registrado(admin_login, "token:invalid_grant")


def test_09_codigo_de_outro_aplicativo_nao_serve(mundo: ServidorLogin, admin_login: Conn) -> None:
    pessoa = _pessoa(mundo)
    vitima = registrar_aplicativo(mundo.base)
    invasor = registrar_aplicativo(mundo.base)
    codigo, verificador = _conectar(mundo, pessoa, vitima)
    resposta = _token(mundo, invasor, codigo, verificador)
    assert resposta.status == 400 and "access_token" not in resposta.corpo
    _registrado(admin_login, "token:invalid_grant")


def test_10_codigo_vencido_nao_serve(mundo: ServidorLogin, admin_login: Conn) -> None:
    pessoa = _pessoa(mundo)
    app = registrar_aplicativo(mundo.base)
    codigo, verificador = _conectar(mundo, pessoa, app)
    mundo.relogio.agora += 61
    resposta = _token(mundo, app, codigo, verificador)
    assert resposta.status == 400 and "access_token" not in resposta.corpo
    _registrado(admin_login, "token:invalid_grant")


def test_11_refresh_reutilizado_derruba_a_cadeia(mundo: ServidorLogin, admin_login: Conn) -> None:
    pessoa = _pessoa(mundo)
    tokens = _tokens(mundo, pessoa)
    novo = _renovar(mundo, tokens["client_id"], tokens["refresh_token"])
    assert novo.status == 200
    acesso_novo = json.loads(novo.corpo)["access_token"]
    assert _mcp(mundo, acesso_novo).status != 401
    de_novo = _renovar(mundo, tokens["client_id"], tokens["refresh_token"])
    assert de_novo.status == 400 and "access_token" not in de_novo.corpo
    assert _mcp(mundo, acesso_novo).status == 401, "o reuso precisa revogar a cadeia inteira"
    _registrado(admin_login, "reuso_refresh")
    _registrado(admin_login, "token:invalid_grant")


def test_12_refresh_de_outro_aplicativo_nao_serve(mundo: ServidorLogin, admin_login: Conn) -> None:
    tokens = _tokens(mundo, _pessoa(mundo))
    invasor = registrar_aplicativo(mundo.base)
    resposta = _renovar(mundo, invasor["client_id"], tokens["refresh_token"])
    assert resposta.status == 400 and "access_token" not in resposta.corpo
    _registrado(admin_login, "token:invalid_grant")


# === 3. o Bearer no /mcp ===


def test_13_token_vencido_nao_entra(mundo: ServidorLogin, admin_login: Conn) -> None:
    acesso = _tokens(mundo, _pessoa(mundo))["access_token"]
    assert _mcp(mundo, acesso).status != 401
    mundo.relogio.agora += 3601
    resposta = _mcp(mundo, acesso)
    assert resposta.status == 401 and "esperando" not in resposta.corpo
    _registrado(admin_login, "mcp:token_invalido")


def test_14_token_revogado_nao_entra(mundo: ServidorLogin, admin_login: Conn) -> None:
    tokens = _tokens(mundo, _pessoa(mundo))
    revogado = pedir(
        mundo.base + "/revoke",
        metodo="POST",
        dados={"token": tokens["access_token"], "client_id": tokens["client_id"]},
    )
    assert revogado.status == 200
    assert _mcp(mundo, tokens["access_token"]).status == 401
    _registrado(admin_login, "mcp:token_invalido")


def test_15_token_de_outro_sistema_nao_entra(mundo: ServidorLogin, admin_login: Conn) -> None:
    de_fora = _pessoa(mundo, "dono", "clinica-ficticia")
    acesso = _tokens(mundo, de_fora)["access_token"]
    resposta = _mcp(mundo, acesso)
    assert resposta.status == 401 and "esperando" not in resposta.corpo
    _registrado(admin_login, "mcp:token_outro_sistema")


@pytest.mark.parametrize(
    "cabecalho",
    [
        "Bearer ",
        "Bearer lixo",
        "Bearer " + "a" * 5000,
        "Basic dXNlcjpzZW5oYQ==",
        "Token abc",
        "bearer",
    ],
)
def test_16_bearer_malformado_e_barrado(
    mundo: ServidorLogin, admin_login: Conn, cabecalho: str
) -> None:
    resposta = pedir(
        mundo.mcp,
        metodo="POST",
        corpo_json=b"{}",
        cabecalhos={"Authorization": cabecalho, "Accept": "application/json"},
    )
    assert resposta.status == 401 and "WWW-Authenticate" in resposta.cabecalhos
    _registrado(admin_login, "mcp:token_invalido")


def test_17_sem_token_e_barrado(mundo: ServidorLogin, admin_login: Conn) -> None:
    resposta = _mcp(mundo, None)
    assert resposta.status == 401 and "esperando" not in resposta.corpo
    _registrado(admin_login, "mcp:sem_token")


def test_18_host_estranho_e_barrado_mesmo_com_token_valido(
    mundo: ServidorLogin, admin_login: Conn
) -> None:
    acesso = _tokens(mundo, _pessoa(mundo))["access_token"]
    resposta = _mcp(mundo, acesso, Host="evil.example")
    assert resposta.status in (400, 403, 421) and "esperando" not in resposta.corpo
    _registrado(admin_login, "mcp:host_invalido")


def test_19_sessao_de_outra_pessoa_nao_serve(mundo: ServidorLogin, admin_login: Conn) -> None:
    ana, beto = _pessoa(mundo), _pessoa(mundo)
    token_ana = _tokens(mundo, ana)["access_token"]
    token_beto = _tokens(mundo, beto)["access_token"]
    inicio = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "t", "version": "1"},
            },
        }
    ).encode()
    cab = {"Accept": "application/json, text/event-stream"}
    aberta = pedir(
        mundo.mcp,
        metodo="POST",
        corpo_json=inicio,
        cabecalhos={**cab, "Authorization": f"Bearer {token_ana}"},
    )
    sessao = aberta.cabecalhos.get("mcp-session-id")
    assert aberta.status == 200 and sessao
    roubo = _mcp(mundo, token_beto, **{"mcp-session-id": sessao})
    assert roubo.status == 404 and "esperando" not in roubo.corpo
    _registrado(admin_login, "mcp:sessao_invalida")


# === 4. a tela de login ===


def test_20_forca_bruta_no_codigo_do_celular_bloqueia(
    mundo: ServidorLogin, admin_login: Conn
) -> None:
    pessoa = _pessoa(mundo)
    app = registrar_aplicativo(mundo.base)
    _, desafio = pkce()
    url = _authorize(mundo.base, app, desafio).local
    errado = codigo_do_passo(pessoa.segredo, passo_de(mundo.relogio.agora) + 1000)
    for _ in range(5):
        resposta = entrar_pela_tela(url, pessoa.email, SENHA, errado)
        assert resposta.status in (401, 429) and "code=" not in resposta.local
    assert [f for _, f in _tipos(admin_login, "falha_login")] == ["segundo_fator"] * 5
    assert len(_tipos(admin_login, "bloqueio")) >= 1
    # Com a senha e o código CERTOS, num pedido novo, continua barrado.
    novo = _authorize(mundo.base, app, desafio).local
    certo = codigo_celular(pessoa, mundo.relogio)
    resposta = entrar_pela_tela(novo, pessoa.email, SENHA, certo)
    assert resposta.status == 429 and "Retry-After" in resposta.cabecalhos
    assert "code=" not in resposta.local
    assert _tipos(admin_login, "tentativa_bloqueada")


def test_21_forca_bruta_na_senha_de_email_que_nao_existe_tambem_bloqueia(
    mundo: ServidorLogin, admin_login: Conn
) -> None:
    app = registrar_aplicativo(mundo.base)
    _, desafio = pkce()
    fantasma = _email()
    for _ in range(5):
        url = _authorize(mundo.base, app, desafio).local
        resposta = entrar_pela_tela(url, fantasma, "senha-qualquer-123", "123456")
        assert resposta.status == 401
    url = _authorize(mundo.base, app, desafio).local
    assert entrar_pela_tela(url, fantasma, "senha-qualquer-123", "123456").status == 429
    assert [f for _, f in _tipos(admin_login, "falha_login")] == ["senha"] * 5
    assert len(_tipos(admin_login, "bloqueio")) >= 1


def test_22_codigo_de_recuperacao_reutilizado_e_barrado(
    mundo: ServidorLogin, admin_login: Conn
) -> None:
    pessoa = _pessoa(mundo)
    app = registrar_aplicativo(mundo.base)
    _, desafio = pkce()
    usado = pessoa.recuperacao[0]
    primeira = entrar_pela_tela(
        _authorize(mundo.base, app, desafio).local, pessoa.email, SENHA, usado
    )
    assert _conectou(primeira)
    de_novo = entrar_pela_tela(
        _authorize(mundo.base, app, desafio).local, pessoa.email, SENHA, usado
    )
    assert de_novo.status == 401 and "code=" not in de_novo.local
    assert ("oauth", "segundo_fator") in _tipos(admin_login, "falha_login")


def test_23_codigo_do_celular_usado_nao_vale_de_novo(
    mundo: ServidorLogin, admin_login: Conn
) -> None:
    pessoa = _pessoa(mundo)
    app = registrar_aplicativo(mundo.base)
    _, desafio = pkce()
    codigo = codigo_do_passo(pessoa.segredo, passo_de(mundo.relogio.agora))
    primeira = entrar_pela_tela(
        _authorize(mundo.base, app, desafio).local, pessoa.email, SENHA, codigo
    )
    assert _conectou(primeira)
    repetida = entrar_pela_tela(
        _authorize(mundo.base, app, desafio).local, pessoa.email, SENHA, codigo
    )
    assert repetida.status == 401 and "code=" not in repetida.local
    assert ("oauth", "segundo_fator") in _tipos(admin_login, "falha_login")


def test_24_usuario_desativado_nao_entra_nem_com_token_antigo(
    mundo: ServidorLogin, admin_login: Conn
) -> None:
    pessoa = _pessoa(mundo)
    acesso = _tokens(mundo, pessoa)["access_token"]
    mundo.cadastro.desativar(pessoa.email)
    app = registrar_aplicativo(mundo.base)
    _, desafio = pkce()
    url = _authorize(mundo.base, app, desafio).local
    resposta = entrar_pela_tela(url, pessoa.email, SENHA, codigo_celular(pessoa, mundo.relogio))
    assert resposta.status == 401 and "code=" not in resposta.local
    assert _mcp(mundo, acesso).status == 401
    assert ("oauth", "senha") in _tipos(admin_login, "falha_login")
    _registrado(admin_login, "mcp:token_invalido")


def test_25_csrf_no_login_e_barrado(mundo: ServidorLogin, admin_login: Conn) -> None:
    pessoa = _pessoa(mundo)
    app = registrar_aplicativo(mundo.base)
    _, desafio = pkce()
    url = _authorize(mundo.base, app, desafio).local
    pedido, csrf, cookie = _tela(url)
    outro_pedido, outro_csrf, outro_cookie = _tela(_authorize(mundo.base, app, desafio).local)
    campos = {
        "pedido": pedido,
        "email": pessoa.email,
        "senha": SENHA,
        "codigo": codigo_celular(pessoa, mundo.relogio),
        "acao": "entrar",
    }
    envios = {
        "sem cookie": ({**campos, "csrf": csrf}, {}),
        "sem campo csrf": (campos, {"Cookie": cookie}),
        "csrf errado": ({**campos, "csrf": "x" * 43}, {"Cookie": cookie}),
        "csrf de outro pedido": ({**campos, "csrf": outro_csrf}, {"Cookie": outro_cookie}),
    }
    for nome, (dados, cabecalhos) in envios.items():
        resposta = pedir(mundo.base + "/entrar", metodo="POST", dados=dados, cabecalhos=cabecalhos)
        assert resposta.status == 403, nome
        assert "code=" not in resposta.local, nome
    _registrado(admin_login, "entrar:csrf_invalido")
    assert _tipos(admin_login, "login_ok") == []


# === 5. papéis e aplicativos ===


@pytest.mark.anyio
async def test_26_operacao_nao_le_area_de_outro_papel(
    mundo: ServidorLogin, admin_login: Conn
) -> None:
    pessoa = _pessoa(mundo, "operacao")
    acesso = (await anyio.to_thread.run_sync(_tokens, mundo, pessoa))["access_token"]
    proibidas = set(ROTULOS) - carregar_sistema().views_do_papel("operacao")
    assert len(proibidas) == 3
    async with Client(mundo.mcp, auth=BearerAuth(acesso)) as cliente:
        for nome in sorted(proibidas):
            resposta = await cliente.call_tool(nome, {})
            dados = json.loads(str(resposta.content[0].text))  # type: ignore[union-attr]
            assert dados["ok"] is False and dados["motivo"] == "papel", nome
            assert "dados" not in dados, nome
    recusadas = admin_login.execute(
        "select count(*) from mcp_log.consultas where usuario = %s and recusada", (pessoa.email,)
    ).fetchone()
    assert recusadas == (len(proibidas),)
    _registrado(admin_login, "consulta:area_fora_do_papel")


def test_27_desconectar_aplicativo_de_outro_nao_funciona(
    mundo: ServidorLogin, admin_login: Conn
) -> None:
    tokens = _tokens(mundo, _pessoa(mundo))
    invasor = registrar_aplicativo(mundo.base)
    resposta = pedir(
        mundo.base + "/revoke",
        metodo="POST",
        dados={"token": tokens["access_token"], "client_id": invasor["client_id"]},
    )
    assert resposta.status == 200
    assert _mcp(mundo, tokens["access_token"]).status != 401, "o login da vítima caiu"
    _registrado(admin_login, "revoke:token_de_outro_aplicativo")


def test_28_aplicativo_com_segredo_errado_nao_revoga(
    mundo: ServidorLogin, admin_login: Conn
) -> None:
    corpo = {
        "redirect_uris": [REDIRECT],
        "client_name": "Com Segredo",
        "token_endpoint_auth_method": "client_secret_post",
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
    }
    registro = pedir(mundo.base + "/register", metodo="POST", corpo_json=json.dumps(corpo).encode())
    app = json.loads(registro.corpo)
    resposta = pedir(
        mundo.base + "/revoke",
        metodo="POST",
        dados={"token": "qualquer", "client_id": app["client_id"], "client_secret": "errado"},
    )
    assert resposta.status == 401
    _registrado(admin_login, "revoke:unauthorized_client")


def test_29_registro_de_aplicativo_com_destino_perigoso_e_barrado(
    mundo: ServidorLogin, admin_login: Conn
) -> None:
    for destino in ("javascript:alert(1)", "http://invasor.example/cb", "https://x.example/*"):
        corpo = {"redirect_uris": [destino], "client_name": "Invasor"}
        resposta = pedir(
            mundo.base + "/register", metodo="POST", corpo_json=json.dumps(corpo).encode()
        )
        assert resposta.status == 400, destino
    _registrado(admin_login, "register:invalid_redirect_uri")


# === 6. papel inventado ===


def test_31_pessoa_com_papel_com_caminho_e_recusada(mundo: ServidorLogin) -> None:
    for papel in ("../dono", "dono/../x", "root", ""):
        with pytest.raises(UsuarioError, match="Papel inválido"):
            mundo.cadastro.criar(_email(), "Pessoa Fictícia", papel, "empresa-ficticia", SENHA)


# === 7. o painel ===


def test_34_painel_sem_login_nao_mostra_nada(mundo: ServidorLogin) -> None:
    for caminho in (
        "/painel",
        "/painel/",
        "/painel/ligacao",
        "/painel/regras",
        "/painel/dados.json",
    ):
        resposta = pedir(mundo.base + caminho)
        assert resposta.status in (303, 401), caminho
        assert "esperando" not in resposta.corpo and "@" not in resposta.corpo
    assert pedir(mundo.base + "/painel/api/consultas").status == 404


def test_35_se_o_painel_for_criado_os_ataques_dele_precisam_existir() -> None:
    codigo = "\n".join(p.read_text(encoding="utf-8") for p in (RAIZ / "src").rglob("*.py"))
    if "/painel" not in codigo:
        return
    assert (RAIZ / "tests" / "test_ataques_painel.py").exists(), (
        "Há código de painel: escreva tests/test_ataques_painel.py com os ataques de painel sem "
        "login, papel não dono, POST sem CSRF, cookie depois de sair, configuração sem o código "
        "do celular, desconectar aplicativo de outro sistema."
    )


# === 8. o que fica (e o que não fica) no log ===


def test_36_o_log_de_seguranca_nao_guarda_segredos(mundo: ServidorLogin, admin_login: Conn) -> None:
    pessoa = _pessoa(mundo)
    app = registrar_aplicativo(mundo.base)
    segredos = ["segredo-do-state-123456", "senha-que-o-invasor-tentou-1", "Bearer-secreto-ZZZ"]
    _, desafio = pkce()
    _authorize(mundo.base, app, desafio, state=None)
    _authorize(mundo.base, app, desafio, resource="https://x.example/" + segredos[0])
    url = _authorize(mundo.base, app, desafio, state=segredos[0]).local
    entrar_pela_tela(url, pessoa.email, segredos[1], "000000")
    pedir(
        mundo.mcp,
        metodo="POST",
        corpo_json=b"{}",
        cabecalhos={"Authorization": f"Bearer {segredos[2]}", "Accept": "application/json"},
    )
    linhas = admin_login.execute("select t::text from mcp_log.seguranca t").fetchall()
    assert linhas
    tudo = "\n".join(str(linha[0]) for linha in linhas)
    for segredo in segredos:
        assert segredo not in tudo
    assert pessoa.email not in tudo and CHAVE_TESTE not in tudo


def test_37_origem_e_registrada_e_nome_do_ataque_e_curto(
    mundo: ServidorLogin, admin_login: Conn
) -> None:
    _mcp(mundo, None)
    linha = admin_login.execute(
        "select canal, origem, ataque from mcp_log.seguranca where tipo = 'ataque_barrado'"
    ).fetchone()
    assert linha == ("mcp", "127.0.0.1", "mcp:sem_token")


# === 9. o vigia em si ===


@pytest.mark.parametrize(
    ("endpoint", "status", "corpo", "esperado"),
    [
        ("token", 400, b'{"error":"invalid_grant"}', "token:invalid_grant"),
        ("token", 400, b"nao e json", "token:http_400"),
        ("token", 200, b"{}", None),
        (
            "register",
            429,
            b'{"error":"temporarily_unavailable"}',
            "register:temporarily_unavailable",
        ),
        ("token", 400, b'{"error":"../../etc/passwd"}', "token:http_400"),
        ("entrar", 401, b"", None),
        ("entrar", 403, b"", "entrar:csrf_invalido"),
        ("mcp", 200, b"", None),
        ("mcp", 401, b"", "mcp:sem_token"),
        ("mcp", 421, b"", "mcp:host_invalido"),
    ],
)
def test_38_classificar_so_devolve_nomes_curtos_e_seguros(
    endpoint: str, status: int, corpo: bytes, esperado: str | None
) -> None:
    assert classificar(endpoint, status, [], corpo, [], {}) == esperado


@pytest.mark.anyio
async def test_39_se_o_log_falhar_a_recusa_continua_valendo(
    config: Config, monkeypatch: pytest.MonkeyPatch
) -> None:
    registro = RegistroSeguranca(config)

    def quebrado(*_: Any, **__: Any) -> bool:
        raise psycopg.OperationalError("banco fora do ar")

    monkeypatch.setattr(registro, "registrar", quebrado)
    enviadas: list[dict[str, Any]] = []

    async def app(scope: Any, receive: Any, send: Any) -> None:
        await send({"type": "http.response.start", "status": 401, "headers": []})
        await send({"type": "http.response.body", "body": b"barrado"})

    async def enviar(mensagem: dict[str, Any]) -> None:
        enviadas.append(mensagem)

    async def receber() -> dict[str, Any]:
        return {"type": "http.request"}

    escopo = {"type": "http", "path": "/mcp", "headers": [], "client": ("127.0.0.1", 1)}
    await VigiaSeguranca(app, registro)(escopo, receber, enviar)
    assert [m.get("status") for m in enviadas if m["type"] == "http.response.start"] == [401]
    assert [m.get("body") for m in enviadas if m["type"] == "http.response.body"] == [b"barrado"]


# === 10. o comando que mostra os ataques ===


def test_40_comando_mostra_os_ataques_em_texto_e_em_json(
    mundo: ServidorLogin, admin_login: Conn
) -> None:
    env = {**ambiente(), "MCP_DB_NOME": mundo.config.pg_database}
    saida, erro = io.StringIO(), io.StringIO()
    assert seguranca.main(["--horas", "1"], saida=saida, erro=erro, env=env) == 0
    assert "Nenhum ataque" in saida.getvalue()

    _mcp(mundo, None)
    saida = io.StringIO()
    assert seguranca.main(["--horas", "1"], saida=saida, erro=erro, env=env) == 0
    assert "mcp:sem_token" in saida.getvalue() and "127.0.0.1" in saida.getvalue()

    saida = io.StringIO()
    assert seguranca.main(["--horas", "1", "--json"], saida=saida, erro=erro, env=env) == 0
    itens = json.loads(saida.getvalue())
    assert itens[0]["ataque"] == "mcp:sem_token" and itens[0]["canal"] == "mcp"
    assert set(itens[0]) == {"quando", "canal", "ataque", "origem"}


def test_41_comando_recusa_horas_fora_do_intervalo() -> None:
    erro = io.StringIO()
    assert seguranca.main(["--horas", "0"], saida=io.StringIO(), erro=erro, env=ambiente()) == 2
    assert "--horas" in erro.getvalue()


def test_42_o_mesmo_ataque_da_mesma_origem_nao_enche_o_log(
    config: Config, admin_login: Conn
) -> None:
    from dataclasses import replace

    registro = RegistroSeguranca(replace(config, chave_totp=CHAVE_TESTE))
    assert registro.registrar("mcp:sem_token", "mcp", "10.0.0.1") is True
    assert registro.registrar("mcp:sem_token", "mcp", "10.0.0.1") is False
    assert registro.registrar("mcp:sem_token", "mcp", "10.0.0.2") is True
    assert registro.registrar("mcp:token_invalido", "mcp", "10.0.0.1") is True
    assert len(_ataques(admin_login)) == 3


@pytest.mark.parametrize(
    ("ataque", "canal"),
    [("../x", "mcp"), ("Maiuscula", "mcp"), ("a b", "mcp"), ("x" * 81, "mcp"), ("mcp:ok", "tv")],
)
def test_43_nome_de_ataque_ou_canal_estranho_nao_entra_no_log(
    config: Config, admin_login: Conn, ataque: str, canal: str
) -> None:
    from dataclasses import replace

    registro = RegistroSeguranca(replace(config, chave_totp=CHAVE_TESTE))
    with pytest.raises(ValueError, match="inválido"):
        registro.registrar(ataque, canal, "10.0.0.1")
    assert _ataques(admin_login) == []
