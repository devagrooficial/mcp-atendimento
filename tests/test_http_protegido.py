"""Modo internet do conector: só entra quem fez login, e o log mostra a pessoa de verdade.

Servidor HTTP de verdade (numa thread, só em 127.0.0.1), login pela tela com senha + código do
celular fictício, e o cliente do SDK `mcp` fazendo o fluxo OAuth completo. Só dados fictícios.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from dataclasses import replace
from typing import Any

import anyio.to_thread
import psycopg
import pytest
from mcp import Client
from mcp.client.oauth import BearerAuth, BrowserAuth

from apoio_login import (
    TABELAS_LOGIN,
    Pessoa,
    ServidorLogin,
    abridor_de_login,
    codigo_celular,
    criar_pessoa,
    login_manual,
    pedir,
    servidor_com_login,
)
from mcp_atendimento.banco import _conectar_admin
from mcp_atendimento.config import Config, ambiente
from mcp_atendimento.motor import Motor
from mcp_atendimento.servidor import main
from mcp_atendimento.sistema import ROTULOS, carregar_sistema

pytestmark = pytest.mark.anyio

Conn = psycopg.Connection[tuple[object, ...]]
REDIRECT = "http://localhost:3000/callback"
NOMES_FERRAMENTAS = set(ROTULOS)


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


def _texto(resultado: Any) -> str:
    return str(resultado.content[0].text)


async def _chamar(cliente: Client, nome: str, args: dict[str, Any] | None = None) -> Any:
    return await cliente.call_tool(nome, args or {})


async def _perguntar(cliente: Client, ferramenta: str = "resumo_do_periodo") -> dict[str, Any]:
    resposta: dict[str, Any] = json.loads(_texto(await _chamar(cliente, ferramenta)))
    return resposta


# --- o fluxo OAuth à mão (para ter os tokens em texto e atacar o conector) ---


async def _tokens(servidor: ServidorLogin, pessoa: Pessoa) -> dict[str, Any]:
    codigo = codigo_celular(pessoa, servidor.relogio)
    return await anyio.to_thread.run_sync(login_manual, servidor.base, pessoa, codigo)


def _usuarios_no_log(admin: Conn, *emails: str) -> list[str]:
    linhas = admin.execute(
        "select usuario from mcp_log.consultas where usuario = any(%s) order by id", (list(emails),)
    ).fetchall()
    return [str(linha[0]) for linha in linhas]


# --- sem login ninguém entra ---


async def test_sem_token_o_mcp_responde_401_com_o_endereco_dos_metadados(
    mundo: ServidorLogin,
) -> None:
    corpo = b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
    resposta = await anyio.to_thread.run_sync(
        lambda: pedir(
            mundo.mcp,
            metodo="POST",
            corpo_json=corpo,
            cabecalhos={"Accept": "application/json, text/event-stream"},
        )
    )
    assert resposta.status == 401
    desafio = resposta.cabecalhos["WWW-Authenticate"]
    assert desafio.startswith("Bearer ")
    # RFC 9728: o cliente descobre onde estão as regras do login por este endereço.
    assert f'resource_metadata="{mundo.base}/.well-known/oauth-protected-resource/mcp"' in desafio
    assert "tools" not in resposta.corpo and "esperando" not in resposta.corpo


@pytest.mark.parametrize(
    "cabecalho",
    [
        "Bearer ",
        "Bearer lixo",
        "Bearer " + "a" * 5000,
        "Bearer não-ascii-ção",
        "Basic dXNlcjpzZW5oYQ==",
        "bearer",
        "Token abc",
    ],
)
async def test_token_estranho_ou_mal_formado_e_recusado(
    mundo: ServidorLogin, cabecalho: str
) -> None:
    try:
        cabecalho.encode("ascii")
    except UnicodeEncodeError:
        cabecalho = cabecalho.encode("utf-8").decode("latin-1")
    resposta = await anyio.to_thread.run_sync(
        lambda: pedir(
            mundo.mcp,
            metodo="POST",
            corpo_json=b"{}",
            cabecalhos={"Authorization": cabecalho, "Accept": "application/json"},
        )
    )
    assert resposta.status == 401
    assert "WWW-Authenticate" in resposta.cabecalhos


async def test_metadados_do_recurso_apontam_para_este_servidor_de_login(
    mundo: ServidorLogin,
) -> None:
    resposta = await anyio.to_thread.run_sync(
        pedir, mundo.base + "/.well-known/oauth-protected-resource/mcp"
    )
    assert resposta.status == 200
    meta = json.loads(resposta.corpo)
    assert meta["resource"] == mundo.mcp
    assert meta["authorization_servers"] == [mundo.base]
    assert meta["scopes_supported"] == ["dados:ler"]
    servidor_auth = await anyio.to_thread.run_sync(
        pedir, mundo.base + "/.well-known/oauth-authorization-server"
    )
    assert json.loads(servidor_auth.corpo)["issuer"] == mundo.base


async def test_saude_e_pronto_continuam_abertos_e_sem_dados(mundo: ServidorLogin) -> None:
    saude = await anyio.to_thread.run_sync(pedir, mundo.base + "/saude")
    pronto = await anyio.to_thread.run_sync(pedir, mundo.base + "/pronto")
    assert (saude.status, json.loads(saude.corpo)) == (200, {"status": "ok"})
    assert (pronto.status, json.loads(pronto.corpo)) == (200, {"status": "pronto"})


# --- o fluxo completo com o cliente do SDK ---


async def test_fluxo_oauth_completo_pelo_cliente_do_sdk(
    mundo: ServidorLogin, admin_login: Conn
) -> None:
    pessoa = criar_pessoa(mundo.cadastro, mundo.relogio, _email())
    erros: list[str] = []
    auth = BrowserAuth(
        "Aplicativo de Teste", open_url=abridor_de_login(pessoa, mundo.relogio, erros)
    )
    async with Client(mundo.mcp, auth=auth) as cliente:
        assert {f.name for f in (await cliente.list_tools()).tools} == NOMES_FERRAMENTAS
        resposta = await _perguntar(cliente)
        assert resposta["ok"] and resposta["dados"]["conversas"] > 0
        recusa = json.loads(
            _texto(await _chamar(cliente, "resumo_do_periodo", {"de": "31/12/2026"}))
        )
        assert recusa["ok"] is False and recusa["motivo"] == "parametro"
    assert erros == []
    # O log mostra a pessoa de verdade, nunca o usuário de desenvolvimento.
    assert _usuarios_no_log(admin_login, pessoa.email) == [pessoa.email, pessoa.email]
    assert _usuarios_no_log(admin_login, mundo.config.usuario_dev) == []


async def test_login_com_senha_errada_nao_entrega_o_token(mundo: ServidorLogin) -> None:
    pessoa = criar_pessoa(mundo.cadastro, mundo.relogio, _email())
    erros: list[str] = []
    auth = BrowserAuth(
        "Aplicativo de Teste",
        open_url=abridor_de_login(pessoa, mundo.relogio, erros, senha="senha-errada-123"),
    )
    with pytest.raises(Exception):  # noqa: B017, PT011 - o SDK desiste depois de esperar a tela
        with anyio.fail_after(4):
            async with Client(mundo.mcp, auth=auth) as cliente:
                await cliente.list_tools()
    assert erros and "login recusado" in erros[0]


# --- com token, quem pergunta é a pessoa do token ---


async def test_cada_pessoa_aparece_no_log_com_o_proprio_nome(
    mundo: ServidorLogin, admin_login: Conn
) -> None:
    ana = criar_pessoa(mundo.cadastro, mundo.relogio, _email())
    beto = criar_pessoa(mundo.cadastro, mundo.relogio, _email())
    token_ana = (await _tokens(mundo, ana))["access_token"]
    token_beto = (await _tokens(mundo, beto))["access_token"]
    async with (
        Client(mundo.mcp, auth=BearerAuth(token_ana)) as c_ana,
        Client(mundo.mcp, auth=BearerAuth(token_beto)) as c_beto,
    ):
        await _perguntar(c_ana)
        await _perguntar(c_beto)
        await _perguntar(c_ana, "tempo_de_resposta")
    assert _usuarios_no_log(admin_login, ana.email, beto.email) == [
        ana.email,
        beto.email,
        ana.email,
    ]


async def test_o_papel_do_token_decide_o_que_a_pessoa_enxerga(mundo: ServidorLogin) -> None:
    sistema = carregar_sistema()
    vistos: dict[str, dict[str, dict[str, Any]]] = {}
    for papel in ("dono", "gestor", "leitor", "operacao"):
        pessoa = criar_pessoa(mundo.cadastro, mundo.relogio, _email(), papel)
        token = (await _tokens(mundo, pessoa))["access_token"]
        async with Client(mundo.mcp, auth=BearerAuth(token)) as cliente:
            vistos[papel] = {nome: await _perguntar(cliente, nome) for nome in ROTULOS}
        liberadas = {nome for nome, r in vistos[papel].items() if r["ok"]}
        assert liberadas == sistema.views_do_papel(papel), papel
        recusadas = [r["motivo"] for r in vistos[papel].values() if not r["ok"]]
        assert set(recusadas) <= {"papel"}, papel
    for papel, com_lista in (
        ("dono", True),
        ("gestor", True),
        ("leitor", False),
        ("operacao", True),
    ):
        assert ("lista" in vistos[papel]["conversas_pendentes"]["dados"]) is com_lista, papel
        # Nenhum papel recebe nome, telefone, identificador da Meta ou texto de conversa.
        texto = json.dumps(vistos[papel], ensure_ascii=False)
        for proibido in (" Fictício ", "5500900", "BR.0000", "wamid", "prazo de entrega"):
            assert proibido not in texto, (papel, proibido)


async def test_o_limite_por_minuto_vale_por_pessoa(config: Config, admin_login: Conn) -> None:
    pouco = replace(config, limite_por_minuto=2)
    with servidor_com_login(pouco, motor=Motor(pouco, carregar_sistema())) as mundo:
        ana = criar_pessoa(mundo.cadastro, mundo.relogio, _email())
        beto = criar_pessoa(mundo.cadastro, mundo.relogio, _email())
        token_ana = (await _tokens(mundo, ana))["access_token"]
        token_beto = (await _tokens(mundo, beto))["access_token"]
        async with (
            Client(mundo.mcp, auth=BearerAuth(token_ana)) as c_ana,
            Client(mundo.mcp, auth=BearerAuth(token_beto)) as c_beto,
        ):
            assert (await _perguntar(c_ana))["ok"] is True
            assert (await _perguntar(c_ana))["ok"] is True
            terceira = await _perguntar(c_ana)
            assert terceira["ok"] is False and terceira["espere_segundos"] > 0
            # Quem não estourou continua podendo perguntar.
            assert (await _perguntar(c_beto))["ok"] is True


# --- o token deixa de valer ---


async def test_token_revogado_vencido_ou_de_pessoa_desativada_nao_entra_mais(
    mundo: ServidorLogin,
) -> None:
    pessoa = criar_pessoa(mundo.cadastro, mundo.relogio, _email())
    tokens = await _tokens(mundo, pessoa)
    acesso = tokens["access_token"]

    def chamar_mcp(token: str) -> int:
        return pedir(
            mundo.mcp,
            metodo="POST",
            corpo_json=b"{}",
            cabecalhos={"Authorization": f"Bearer {token}", "Accept": "application/json"},
        ).status

    assert await anyio.to_thread.run_sync(chamar_mcp, acesso) != 401
    revogado = pedir(
        mundo.base + "/revoke",
        metodo="POST",
        dados={"token": acesso, "client_id": tokens["client_id"]},
    )
    assert revogado.status == 200
    assert await anyio.to_thread.run_sync(chamar_mcp, acesso) == 401

    novo = (await _tokens(mundo, pessoa))["access_token"]
    assert await anyio.to_thread.run_sync(chamar_mcp, novo) != 401
    mundo.relogio.agora += 3601
    assert await anyio.to_thread.run_sync(chamar_mcp, novo) == 401

    ultimo = (await _tokens(mundo, pessoa))["access_token"]
    assert await anyio.to_thread.run_sync(chamar_mcp, ultimo) != 401
    mundo.cadastro.desativar(pessoa.email)
    assert await anyio.to_thread.run_sync(chamar_mcp, ultimo) == 401


async def test_token_de_pessoa_de_outro_sistema_nao_serve_neste_conector(
    mundo: ServidorLogin,
) -> None:
    de_fora = criar_pessoa(mundo.cadastro, mundo.relogio, _email(), "dono", "clinica-ficticia")
    tokens = await _tokens(mundo, de_fora)
    resposta = await anyio.to_thread.run_sync(
        lambda: pedir(
            mundo.mcp,
            metodo="POST",
            corpo_json=b"{}",
            cabecalhos={
                "Authorization": f"Bearer {tokens['access_token']}",
                "Accept": "application/json",
            },
        )
    )
    assert resposta.status == 401


async def test_sessao_aberta_por_uma_pessoa_nao_serve_para_outra(
    mundo: ServidorLogin,
) -> None:
    ana = criar_pessoa(mundo.cadastro, mundo.relogio, _email())
    beto = criar_pessoa(mundo.cadastro, mundo.relogio, _email())
    token_ana = (await _tokens(mundo, ana))["access_token"]
    token_beto = (await _tokens(mundo, beto))["access_token"]
    cabecalhos = {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }
    inicio = await anyio.to_thread.run_sync(
        lambda: pedir(
            mundo.mcp,
            metodo="POST",
            corpo_json=json.dumps(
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
            ).encode(),
            cabecalhos={**cabecalhos, "Authorization": f"Bearer {token_ana}"},
        )
    )
    sessao_id = inicio.cabecalhos.get("mcp-session-id")
    assert inicio.status == 200 and sessao_id
    roubo = await anyio.to_thread.run_sync(
        lambda: pedir(
            mundo.mcp,
            metodo="POST",
            corpo_json=b'{"jsonrpc":"2.0","id":2,"method":"tools/list"}',
            cabecalhos={
                **cabecalhos,
                "Authorization": f"Bearer {token_beto}",
                "mcp-session-id": sessao_id,
            },
        )
    )
    assert roubo.status == 404


# --- o servidor de verdade (processo) ---


def test_sem_a_chave_do_2fa_o_modo_http_nao_sobe(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("MCP_CHAVE_TOTP", "")
    assert main(["--transporte", "http", "--porta", "8791"]) == 2
    assert "Não foi possível iniciar" in capsys.readouterr().err


def test_sem_a_senha_da_role_de_login_o_modo_http_nao_sobe(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("MCP_AUTH_SENHA", "")
    assert main(["--transporte", "http", "--porta", "8791"]) == 2
    assert "MCP_AUTH_SENHA" in capsys.readouterr().err


async def test_host_estranho_e_barrado_mesmo_com_token_valido(mundo: ServidorLogin) -> None:
    pessoa = criar_pessoa(mundo.cadastro, mundo.relogio, _email())
    token = (await _tokens(mundo, pessoa))["access_token"]
    resposta = await anyio.to_thread.run_sync(
        lambda: pedir(
            mundo.mcp,
            metodo="POST",
            corpo_json=b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}',
            cabecalhos={
                "Host": "evil.example",
                "Authorization": f"Bearer {token}",
                "Accept": "application/json, text/event-stream",
            },
        )
    )
    assert resposta.status in (400, 403, 421)
    assert "esperando" not in resposta.corpo
