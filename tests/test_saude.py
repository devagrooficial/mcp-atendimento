"""/saude e /pronto: respondem sem login, sem dados, e o banco fora do ar vira 503 genérico."""

from __future__ import annotations

import dataclasses
import http.client
import io
import json
import logging
import os
import socket
import subprocess
import sys
import time
import uuid
from collections.abc import Callable, Iterator
from typing import Any

import anyio.to_thread
import pytest
from mcp import Client
from mcp.client.oauth import BearerAuth
from starlette.requests import Request
from starlette.responses import Response

from apoio_login import (
    CHAVE_DO_APP,
    SENHA,
    TABELAS_LOGIN,
    Relogio,
    codigo_celular,
    criar_pessoa,
    login_manual,
)
from conftest import BANCO_TESTE
from mcp_atendimento.config import RAIZ_PROJETO, Config, ambiente, carregar
from mcp_atendimento.logs_json import FormatadorJson, configurar_logs
from mcp_atendimento.saude import MOTIVO_BANCO, Saude
from mcp_atendimento.servidor import criar_servidor
from mcp_atendimento.sistema import carregar_sistema
from mcp_atendimento.usuarios import CadastroUsuarios

SENHA_SECRETA = "senha-secreta-12345"
SEGREDO_NO_ERRO = "host-secreto.interno usuario=atend_config select * from mcp_config.ligacao"


def _config_falsa() -> Config:
    return carregar(
        {
            "MCP_REGISTRO_SENHA": SENHA_SECRETA,
            "MCP_CONFIG_SENHA": SENHA_SECRETA + "2",
        }
    )


def _saude(
    verificar: Callable[[Config], None] | None = None,
    *,
    relogio: Callable[[], float] | None = None,
) -> Saude:
    argumentos: dict[str, Any] = {}
    if verificar is not None:
        argumentos["verificar_banco"] = verificar
    if relogio is not None:
        argumentos["relogio"] = relogio
    return Saude(_config_falsa(), **argumentos)


def _pedido(caminho: str) -> Request:
    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": caminho,
            "headers": [],
            "query_string": b"",
            "server": ("127.0.0.1", 8765),
        }
    )


def _corpo(resposta: Response) -> dict[str, Any]:
    dados: dict[str, Any] = json.loads(bytes(resposta.body))
    return dados


pytestmark = pytest.mark.anyio


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


# --- sem banco: a lógica das duas rotas ---------------------------------------------------------


async def test_saude_responde_ok_sem_consultar_o_banco() -> None:
    def nunca(_: Config) -> None:
        raise AssertionError("/saude não pode tocar no banco")

    resposta = await _saude(nunca).rota_saude(_pedido("/saude"))
    assert resposta.status_code == 200
    assert _corpo(resposta) == {"status": "ok"}
    assert resposta.headers["cache-control"] == "no-store"


async def test_pronto_responde_200_quando_tudo_esta_bem() -> None:
    chamadas: list[str] = []
    resposta = await _saude(lambda _: chamadas.append("x")).rota_pronto(_pedido("/pronto"))
    assert resposta.status_code == 200
    assert _corpo(resposta) == {"status": "pronto"}
    assert chamadas == ["x"]


async def test_banco_fora_do_ar_vira_503_com_motivo_generico(
    caplog: pytest.LogCaptureFixture,
) -> None:
    def cai(_: Config) -> None:
        raise RuntimeError(SEGREDO_NO_ERRO)

    with caplog.at_level(logging.DEBUG):
        resposta = await _saude(cai).rota_pronto(_pedido("/pronto"))
    assert resposta.status_code == 503
    assert _corpo(resposta) == {"status": "indisponivel", "motivo": MOTIVO_BANCO}
    texto = bytes(resposta.body).decode() + caplog.text
    for segredo in ("host-secreto", "atend_config", "mcp_config", SENHA_SECRETA, "select"):
        assert segredo not in texto
    assert "RuntimeError" in caplog.text


async def test_resultado_fica_guardado_por_poucos_segundos() -> None:
    agora = [100.0]
    chamadas: list[int] = []

    def banco(_: Config) -> None:
        chamadas.append(1)
        if len(chamadas) == 1:
            raise RuntimeError("fora")

    saude = _saude(banco, relogio=lambda: agora[0])
    assert (await saude.rota_pronto(_pedido("/pronto"))).status_code == 503
    agora[0] += 1
    assert (await saude.rota_pronto(_pedido("/pronto"))).status_code == 503
    assert len(chamadas) == 1
    agora[0] += 10
    assert (await saude.rota_pronto(_pedido("/pronto"))).status_code == 200
    assert len(chamadas) == 2


# --- com banco: a verificação de verdade --------------------------------------------------------


def _porta_livre() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


async def test_pronto_com_banco_de_teste_ligado(config: Config, banco_teste: str) -> None:
    saude = Saude(config)
    resposta = await saude.rota_pronto(_pedido("/pronto"))
    assert resposta.status_code == 200
    assert _corpo(resposta) == {"status": "pronto"}


@pytest.mark.parametrize("defeito", ["porta", "senha_config", "senha_registro", "banco"])
async def test_pronto_com_banco_quebrado_responde_503(
    config: Config, banco_teste: str, defeito: str
) -> None:
    quebras = {
        "porta": {"pg_port": _porta_livre()},
        "senha_config": {"config_senha": "senha-errada-123456"},
        "senha_registro": {"registro_senha": "senha-errada-123456"},
        "banco": {"pg_database": "banco_que_nao_existe"},
    }
    saude = Saude(dataclasses.replace(config, **quebras[defeito]))
    resposta = await saude.rota_pronto(_pedido("/pronto"))
    assert resposta.status_code == 503
    assert _corpo(resposta) == {"status": "indisponivel", "motivo": MOTIVO_BANCO}


async def test_servidor_registra_as_duas_rotas(config: Config, banco_teste: str) -> None:
    servidor = criar_servidor(config, carregar_sistema())
    app = servidor.streamable_http_app()
    caminhos = {getattr(rota, "path", "") for rota in app.routes}
    assert {"/saude", "/pronto", "/mcp"} <= caminhos


# --- servidor de verdade (HTTP) e logs ---------------------------------------------------------


def _ambiente_filho(**extra: str) -> dict[str, str]:
    env = {k: v for k, v in ambiente().items() if k.startswith(("MCP_", "PG", "PATH", "HOME"))}
    env["MCP_DB_NOME"] = BANCO_TESTE
    env["MCP_USUARIO_DEV"] = f"filho-{uuid.uuid4().hex[:8]}"
    env.update(extra)
    return env


def _subir(env: dict[str, str]) -> tuple[subprocess.Popen[str], int]:
    porta = _porta_livre()
    processo = subprocess.Popen(  # noqa: S603 - comando fixo, só neste computador
        [sys.executable, "-m", "mcp_atendimento", "--transporte", "http", "--porta", str(porta)],
        cwd=RAIZ_PROJETO,
        env={**os.environ, **env},
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    limite = time.monotonic() + 30
    while time.monotonic() < limite:
        if processo.poll() is not None:
            pytest.fail("O servidor HTTP terminou sem subir.")
        try:
            socket.create_connection(("127.0.0.1", porta), timeout=0.5).close()
            return processo, porta
        except OSError:
            time.sleep(0.2)
    processo.kill()
    pytest.fail("O servidor HTTP não subiu em 30 segundos.")


def _parar(processo: subprocess.Popen[str]) -> list[str]:
    processo.terminate()
    try:
        _, erros = processo.communicate(timeout=15)
    except subprocess.TimeoutExpired:
        processo.kill()
        _, erros = processo.communicate()
    return [linha for linha in erros.splitlines() if linha.strip()]


def _get(porta: int, caminho: str) -> tuple[int, dict[str, str], bytes]:
    conexao = http.client.HTTPConnection("127.0.0.1", porta, timeout=10)
    try:
        conexao.request("GET", caminho)
        r = conexao.getresponse()
        return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read()
    finally:
        conexao.close()


@pytest.fixture
def usuario_limpo(admin: Any) -> Iterator[list[str]]:
    usuarios: list[str] = []
    admin.execute(f"truncate {TABELAS_LOGIN} restart identity")
    admin.commit()
    yield usuarios
    for nome in usuarios:
        admin.execute("delete from mcp_log.consultas where usuario = %s", (nome,))
    admin.execute(f"truncate {TABELAS_LOGIN} restart identity")
    admin.commit()


async def test_http_saude_pronto_e_logs_sem_dados(
    config: Config, banco_teste: str, usuario_limpo: list[str]
) -> None:
    env = _ambiente_filho()
    processo, porta = _subir(env)
    marcador = "2026-marcador-secreto"
    relogio = Relogio()
    cadastro = CadastroUsuarios(
        dataclasses.replace(config, chave_totp=env["MCP_CHAVE_TOTP"]), relogio
    )
    email = f"{uuid.uuid4().hex[:8]}@exemplo.test"
    usuario_limpo.append(email)
    pessoa = criar_pessoa(cadastro, relogio, email)
    try:
        status, cabecalhos, corpo = _get(porta, "/saude")
        assert status == 200 and json.loads(corpo) == {"status": "ok"}
        assert cabecalhos["content-type"].startswith("application/json")
        assert cabecalhos["cache-control"] == "no-store"

        status, _, corpo = _get(porta, "/pronto")
        assert status == 200 and json.loads(corpo) == {"status": "pronto"}

        tokens = await anyio.to_thread.run_sync(
            login_manual,
            f"http://127.0.0.1:{porta}",
            pessoa,
            codigo_celular(pessoa, relogio),
        )
        async with Client(
            f"http://127.0.0.1:{porta}/mcp", auth=BearerAuth(tokens["access_token"])
        ) as cliente:
            resultado = await cliente.call_tool("conversas_pendentes", {})
            assert not resultado.is_error
            assert "Cliente " in str(resultado.content[0].text)  # type: ignore[union-attr]
            falha = await cliente.call_tool("resumo_do_periodo", {"de": marcador})
            assert "parametro" in str(falha.content[0].text)  # type: ignore[union-attr]
        _get(porta, "/saude?token=abc123")
    finally:
        linhas = _parar(processo)

    assert linhas, "o servidor deveria ter escrito logs"
    eventos = [json.loads(linha) for linha in linhas]
    for evento in eventos:
        assert {"hora", "nivel", "origem", "mensagem"} <= evento.keys()
    todo = "\n".join(linhas)
    for proibido in (
        marcador,
        " Fictício ",
        "5500900",
        CHAVE_DO_APP,
        email,
        SENHA,
        tokens["access_token"],
        tokens["refresh_token"],
        env["MCP_CONFIG_SENHA"],
        env["MCP_REGISTRO_SENHA"],
        env["MCP_AUTH_SENHA"],
        "abc123",
    ):
        assert proibido not in todo
    acessos = [e for e in eventos if e["mensagem"] == "acesso"]
    assert {"/saude", "/pronto", "/mcp"} <= {a["caminho"] for a in acessos}
    assert all(
        set(a) == {"hora", "nivel", "origem", "mensagem", "metodo", "caminho", "codigo"}
        for a in acessos
    )
    assert next(a for a in acessos if a["caminho"] == "/pronto")["codigo"] == 200


async def test_http_pronto_responde_503_quando_o_banco_cai(config: Config) -> None:
    env = _ambiente_filho(PGHOST="localhost", PGPORT=str(_porta_livre()))
    processo, porta = _subir(env)
    try:
        status, _, corpo = _get(porta, "/saude")
        assert status == 200
        status, cabecalhos, corpo = _get(porta, "/pronto")
    finally:
        linhas = _parar(processo)
    assert status == 503
    assert json.loads(corpo) == {"status": "indisponivel", "motivo": MOTIVO_BANCO}
    assert cabecalhos["cache-control"] == "no-store"
    todo = corpo.decode() + "\n".join(linhas)
    for proibido in (env["MCP_CONFIG_SENHA"], env["MCP_REGISTRO_SENHA"], "atend_config", "select"):
        assert proibido not in todo
    avisos = [json.loads(linha) for linha in linhas]
    assert any("OperationalError" in a["mensagem"] for a in avisos if a["nivel"] == "WARNING")


# --- logs em JSON --------------------------------------------------------------------------------


def _registro(**campos: Any) -> logging.LogRecord:
    base: dict[str, Any] = {
        "name": "teste",
        "level": logging.INFO,
        "pathname": __file__,
        "lineno": 1,
        "msg": "olá %s",
        "args": ("mundo",),
        "exc_info": None,
    }
    base.update(campos)
    return logging.LogRecord(**base)


def test_log_em_json_tem_so_campos_basicos() -> None:
    linha = FormatadorJson().format(_registro())
    evento = json.loads(linha)
    assert set(evento) == {"hora", "nivel", "origem", "mensagem"}
    assert evento["mensagem"] == "olá mundo" and evento["nivel"] == "INFO"
    assert "\n" not in linha


def test_log_de_erro_mostra_so_o_nome_do_erro() -> None:
    try:
        raise ValueError(SEGREDO_NO_ERRO)
    except ValueError:
        registro = _registro(level=logging.ERROR, msg="deu ruim", args=(), exc_info=sys.exc_info())
    linha = FormatadorJson().format(registro)
    assert json.loads(linha)["erro"] == "ValueError"
    assert "host-secreto" not in linha and "select" not in linha


def test_log_com_mensagem_malformada_nao_quebra() -> None:
    linha = FormatadorJson().format(_registro(msg="valor %d", args=("texto",)))
    assert json.loads(linha)["mensagem"] == "valor %d"


def test_log_de_acesso_nao_traz_endereco_nem_parametros() -> None:
    registro = _registro(
        name="uvicorn.access",
        msg='%s - "%s %s HTTP/%s" %d',
        args=("203.0.113.9:5555", "GET", "/pronto?token=segredo", "1.1", 200),
    )
    linha = FormatadorJson().format(registro)
    assert json.loads(linha) == {
        **json.loads(linha),
        "mensagem": "acesso",
        "metodo": "GET",
        "caminho": "/pronto",
        "codigo": 200,
    }
    assert "203.0.113.9" not in linha and "segredo" not in linha


def test_debug_nao_liga_o_debug_das_bibliotecas() -> None:
    saida = io.StringIO()
    raiz, nosso = logging.getLogger(), logging.getLogger("mcp_atendimento")
    antigos, nivel, nivel_nosso = list(raiz.handlers), raiz.level, nosso.level
    try:
        configurar_logs("DEBUG", saida)
        logging.getLogger("sse_starlette.sse").debug("chunk: %s", "Ana Fictício 1")
        logging.getLogger("mcp.server").debug("resposta: %s", "Ana Fictício 1")
        nosso.debug("nosso detalhe")
        assert "Ana Fictício 1" not in saida.getvalue() and "nosso detalhe" in saida.getvalue()
    finally:
        raiz.handlers[:] = antigos
        raiz.setLevel(nivel)
        nosso.setLevel(nivel_nosso)


def test_configurar_logs_escreve_json_e_aceita_nivel_invalido() -> None:
    saida = io.StringIO()
    raiz = logging.getLogger()
    antigos, nivel_antigo = list(raiz.handlers), raiz.level
    try:
        configurar_logs("nivel-que-nao-existe", saida)
        assert raiz.level == logging.INFO
        logging.getLogger("mcp_atendimento.teste").info("oi")
        assert json.loads(saida.getvalue())["mensagem"] == "oi"
    finally:
        for h in list(raiz.handlers):
            raiz.removeHandler(h)
        for h in antigos:
            raiz.addHandler(h)
        raiz.setLevel(nivel_antigo)
