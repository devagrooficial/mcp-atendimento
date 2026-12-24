"""Atrás do Caddy: endereço real de quem acessa, e lista obrigatória de sites que recebem o login."""

from __future__ import annotations

import dataclasses
from typing import Any

import pytest

from mcp_atendimento.config import Config, ConfigError, _sim_ou_nao
from mcp_atendimento.proxy import ProxyConfiavel, endereco_real
from mcp_atendimento.servidor import conferir_internet


@pytest.mark.parametrize(
    ("cliente", "cabecalho", "esperado"),
    [
        ("127.0.0.1", "203.0.113.7", "203.0.113.7"),
        ("::1", "203.0.113.7", "203.0.113.7"),
        ("127.0.0.1", "1.1.1.1, 203.0.113.7", "203.0.113.7"),  # vale o último (o do Caddy)
        ("127.0.0.1", "2001:db8::1", "2001:db8::1"),
        ("127.0.0.1", None, "127.0.0.1"),
        ("127.0.0.1", "", "127.0.0.1"),
        ("127.0.0.1", "nao-e-ip", "127.0.0.1"),
        ("127.0.0.1", "203.0.113.7<script>", "127.0.0.1"),
        # Quem não é o proxy local não escolhe a própria origem.
        ("198.51.100.9", "203.0.113.7", "198.51.100.9"),
    ],
)
def test_endereco_real(cliente: str, cabecalho: str | None, esperado: str) -> None:
    assert endereco_real(cliente, cabecalho) == esperado


async def _ver_cliente(scope: dict[str, Any]) -> Any:
    visto: dict[str, Any] = {}

    async def app(scope: dict[str, Any], _receive: Any, _send: Any) -> None:
        visto["client"] = scope["client"]

    await ProxyConfiavel(app)(scope, None, None)  # type: ignore[arg-type]
    return visto["client"]


@pytest.mark.anyio
async def test_middleware_troca_so_o_endereco() -> None:
    scope = {
        "type": "http",
        "client": ("127.0.0.1", 5555),
        "headers": [(b"x-forwarded-for", b"203.0.113.7")],
    }
    assert await _ver_cliente(scope) == ("203.0.113.7", 5555)
    assert scope["client"] == ("127.0.0.1", 5555)  # o original não é alterado


@pytest.mark.anyio
async def test_middleware_sem_cabecalho_nao_muda_nada() -> None:
    scope = {"type": "http", "client": ("127.0.0.1", 1), "headers": []}
    assert await _ver_cliente(scope) == ("127.0.0.1", 1)


@pytest.mark.parametrize(("valor", "esperado"), [("", False), ("0", False), ("1", True)])
def test_variavel_sim_ou_nao(valor: str, esperado: bool) -> None:
    assert _sim_ou_nao({"X": valor}, "X") is esperado


@pytest.mark.parametrize("valor", ["true", "sim", "2", "yes"])
def test_variavel_estranha_nao_sobe(valor: str) -> None:
    with pytest.raises(ConfigError):
        _sim_ou_nao({"X": valor}, "X")


def test_endereco_publico_sem_lista_de_sites_nao_sobe(config: Config) -> None:
    publico = dataclasses.replace(config, url_base="https://mcp.exemplo.test", hosts_retorno=())
    with pytest.raises(ConfigError, match="MCP_OAUTH_HOSTS_RETORNO"):
        conferir_internet(publico)


def test_endereco_publico_com_lista_sobe(config: Config) -> None:
    conferir_internet(
        dataclasses.replace(
            config,
            url_base="https://mcp.exemplo.test",
            hosts_retorno=("claude.ai",),
            ligacao_ficticia=False,
        )
    )


@pytest.mark.parametrize("base", ["", "http://127.0.0.1:8765", "http://localhost:8765"])
def test_local_nao_precisa_de_lista(config: Config, base: str) -> None:
    conferir_internet(dataclasses.replace(config, url_base=base, hosts_retorno=()))
