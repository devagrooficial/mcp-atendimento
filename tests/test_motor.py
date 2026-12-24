"""As ferramentas de ponta a ponta no modo local: papel, falta de ligação, cache e apagar."""

from __future__ import annotations

import json
import time
from dataclasses import replace
from typing import Any

import pytest
from mcp.client import Client

from mcp_atendimento.cofre import Cofre
from mcp_atendimento.config import Config
from mcp_atendimento.conversas import Conversas
from mcp_atendimento.motor import MSG_BANCO_FORA, MSG_INESPERADO, Motor, Pedido
from mcp_atendimento.servidor import criar_servidor
from mcp_atendimento.sistema import ROTULOS, carregar_sistema

pytestmark = pytest.mark.anyio
PROIBIDOS = (" Fictício ", "5500900", "BR.0000", "wamid", "entrega")


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
def cfg(config: Config, banco_teste: str) -> Config:
    return replace(config, limite_por_minuto=1000)


async def _perguntar(motor: Motor, cfg: Config, nome: str, **args: Any) -> dict[str, Any]:
    servidor = criar_servidor(cfg, carregar_sistema(), motor=motor)
    async with Client(servidor) as cliente:
        resultado = await cliente.call_tool(nome, args)
        texto = str(resultado.content[0].text)  # type: ignore[union-attr]
    for proibido in PROIBIDOS:
        assert proibido not in texto
    return dict(json.loads(texto))


async def test_cada_ferramenta_responde_com_origem(cfg: Config) -> None:
    motor = Motor(cfg, carregar_sistema())
    for nome in ROTULOS:
        r = await _perguntar(motor, cfg, nome)
        assert r["ok"], r
        if nome != "regras_da_empresa":
            assert "inventadas" in r["origem"]["observacoes"][0]
            assert r["origem"]["dias_de_guarda"] == 90 and r["como_calcula"]
    r = await _perguntar(motor, cfg, "conversas_pendentes", limite=2)
    assert len(r["dados"]["lista"]) == 2 and r["dados"]["esperando"] >= 5


@pytest.mark.parametrize(
    ("nome", "args"),
    [
        ("conversas_pendentes", {"limite": 0}),
        ("conversas_pendentes", {"limite": 51}),
        ("conversas_pendentes", {"espera_minima_minutos": -1}),
        ("resumo_do_periodo", {"de": "31/12/2026"}),
        ("resumo_do_periodo", {"de": "0001-01-01", "ate": "0001-01-01", "comparar": True}),
        ("tempo_de_resposta", {"de": "2026-12-10", "ate": "2026-12-01"}),
        ("movimento_por_horario", {"de": "2020-01-01", "ate": "2026-12-01"}),
    ],
)
async def test_parametro_errado_e_recusado(cfg: Config, nome: str, args: dict[str, Any]) -> None:
    r = await _perguntar(Motor(cfg, carregar_sistema()), cfg, nome, **args)
    assert (r["ok"], r["motivo"]) == (False, "parametro")


async def test_sem_ligacao_diz_o_que_falta(cfg: Config) -> None:
    outra = replace(cfg, sistema="sem-ligacao")
    r = await _perguntar(Motor(outra, carregar_sistema()), outra, "conversas_pendentes")
    assert (r["ok"], r["motivo"]) == (False, "sem_ligacao")


async def test_banco_fora_e_erro_nosso_nao_mostram_numero(cfg: Config) -> None:
    motor = Motor(replace(cfg, numeros_senha="senha-errada-de-teste"), carregar_sistema())
    r = await _perguntar(motor, cfg, "resumo_do_periodo")
    assert (r["ok"], r["mensagem"]) == (False, MSG_BANCO_FORA)

    def quebrar(_: object) -> tuple[dict[str, Any], int]:
        raise RuntimeError("detalhe interno")

    resposta = motor.executar(
        "a@exemplo.test", "dono", "resumo_do_periodo", lambda _: Pedido("", quebrar)
    )
    assert (resposta.ok, resposta.mensagem) == (False, MSG_INESPERADO)


async def test_depois_de_apagar_o_contato_o_cache_nao_devolve(cfg: Config) -> None:
    motor = Motor(cfg, carregar_sistema())
    antes = await _perguntar(motor, cfg, "conversas_pendentes", limite=50)
    assert (await _perguntar(motor, cfg, "conversas_pendentes", limite=50))["cache"]
    alvo = antes["dados"]["lista"][-1]["cliente"]
    assert Conversas(cfg).apagar_contato(int(alvo.split()[1])) == 1
    motor.esquecer()
    depois = await _perguntar(motor, cfg, "conversas_pendentes", limite=50)
    assert depois["dados"]["esperando"] == antes["dados"]["esperando"] - 1
    assert alvo not in json.dumps(depois, ensure_ascii=False)


async def test_leitura_comecada_antes_de_apagar_nao_entra_no_cache(cfg: Config) -> None:
    motor = Motor(cfg, carregar_sistema())
    geracao = motor._cache.geracao
    motor.esquecer()
    motor._cache.guardar(("x",), time.time(), 1, geracao)
    assert motor._cache.buscar(("x",)) is None


async def test_claude_e_painel_concordam_sobre_quem_espera(cfg: Config) -> None:
    ligacao = Cofre(cfg).ligacao()
    assert ligacao is not None
    lista, total, _ = Conversas(cfg).esperando(ligacao.numero_hash, 90)
    r = await _perguntar(Motor(cfg, carregar_sistema()), cfg, "conversas_pendentes", limite=50)
    assert r["dados"]["esperando"] == total
    assert [i["cliente"] for i in r["dados"]["lista"]] == [f"Cliente {e.contato}" for e in lista][
        :50
    ]
