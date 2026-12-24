"""Painel: ligação, horário, quem está esperando, apagar contato e regras, como o dono faria."""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Iterator
from dataclasses import replace
from typing import Any

import anyio
import anyio.to_thread
import psycopg
import pytest
from conversas_ficticias import NUMERO

from apoio_login import (
    CHAVE_DO_APP,
    Resposta,
    ServidorLogin,
    codigo_celular,
    ligar_whatsapp,
    semear,
    servidor_com_login,
)
from mcp_atendimento.config import Config
from mcp_atendimento.motor import Motor, Pedido
from mcp_atendimento.sistema import carregar_sistema
from test_painel import _csrf, _dono, _enviar, _sessao, _ver, admin_painel, mundo

__all__ = ["admin_painel", "mundo"]  # fixtures usadas aqui
Conn = psycopg.Connection[tuple[object, ...]]
Enviar = Callable[..., Resposta]
NOVA = "FICTICIA-chave-nova-da-tela"


@pytest.fixture(autouse=True)
def volta_ao_normal(mundo: ServidorLogin, admin_painel: Conn) -> Iterator[None]:
    yield
    admin_painel.execute(
        "truncate mcp_config.regras, mcp_config.atendimento, mcp_conversas.contatos, "
        "mcp_conversas.mensagens, mcp_conversas.apagados"
    )
    admin_painel.commit()
    ligar_whatsapp(mundo.config)
    semear(mundo.config)


@pytest.fixture
def tela(mundo: ServidorLogin) -> tuple[Callable[[str], str], Enviar]:
    dono = _dono(mundo)
    cookie = _sessao(mundo, dono)
    csrf = _csrf(_ver(mundo, "/painel/regras", cookie).corpo)

    def ver(caminho: str) -> str:
        resposta = _ver(mundo, caminho, cookie)
        assert resposta.status == 200
        assert "no-store" in resposta.cabecalhos["Cache-Control"]
        return resposta.corpo

    def enviar(caminho: str, codigo: str | None = None, **campos: Any) -> Resposta:
        codigo = codigo_celular(dono, mundo.relogio) if codigo is None else codigo
        return _enviar(mundo, caminho, cookie, {"csrf": csrf, "codigo": codigo, **campos})

    return ver, enviar


def _eventos(admin: Conn) -> str:
    linhas = admin.execute(
        "select ataque from mcp_log.seguranca where tipo = 'config_alterada' order by id"
    ).fetchall()
    admin.commit()
    return " ".join(str(linha[0]) for linha in linhas)


def test_dono_desliga_e_liga(tela: Any, admin_painel: Conn) -> None:
    ver, enviar = tela
    pagina = ver("/painel/ligacao")
    assert "Ligado" in pagina and "/webhook/whatsapp" in pagina
    assert CHAVE_DO_APP not in pagina and NUMERO not in pagina
    assert enviar("/painel/ligacao", acao="desligar").local == "/painel/ligacao?feito=desligar"
    assert "Desligado" in ver("/painel/ligacao")
    assert "Nenhum WhatsApp está ligado" in ver("/painel/esperando")
    campos = {"ficticia__numero_id": NUMERO, "ficticia__segredo_do_app": NOVA}
    ligou = enviar("/painel/ligacao", acao="ligar", tipo="ficticia", **campos)
    assert (ligou.status, ligou.local) == (303, "/painel/ligacao?feito=ligar")
    depois = ver(ligou.local)
    assert "WhatsApp ligado." in depois and NOVA not in depois
    assert _eventos(admin_painel) == "ligacao:desligar ligacao:ligar:ficticia"


def test_credencial_recusada_nao_salva_nem_devolve_o_digitado(tela: Any) -> None:
    ver, enviar = tela
    ruim = "chave-errada-digitada"
    campos = {"ficticia__numero_id": NUMERO, "ficticia__segredo_do_app": ruim}
    r = enviar("/painel/ligacao", acao="ligar", tipo="ficticia", **campos)
    assert r.status == 400 and "Nada foi salvo" in r.corpo and ruim not in r.corpo
    r = enviar("/painel/ligacao", acao="ligar", tipo="<b>x")
    assert r.status == 400 and "<b>x" not in r.corpo
    assert "Ligado" in ver("/painel/ligacao")


def test_sem_o_codigo_do_celular_nada_muda(tela: Any, admin_painel: Conn) -> None:
    ver, enviar = tela
    antes = ver("/painel/esperando").count("<tr><td")
    assert antes >= 5
    assert enviar("/painel/ligacao", codigo="000000", acao="desligar").status == 401
    contato = re.search(r"Cliente (\d+)</td>", ver("/painel/esperando"))
    assert contato
    r = enviar("/painel/esperando", codigo="000000", acao="apagar", contato=contato[1])
    assert r.status == 401 and "Quem é a pessoa?" in r.corpo
    assert enviar("/painel/atendimento", codigo="000000", guarda="1").status == 401
    assert ver("/painel/esperando").count("<tr><td") == antes
    assert _eventos(admin_painel) == ""


def test_lista_mostra_nome_e_telefone_e_apagar_tira_a_pessoa(tela: Any, admin_painel: Conn) -> None:
    ver, enviar = tela
    pagina = ver("/painel/esperando")
    assert "Bruno Fictício 101" in pagina and "+55 00 90000-0101" in pagina
    assert "prazo de entrega" not in pagina
    r = enviar("/painel/esperando", acao="procurar", quem="(00) 90000-0101")
    assert r.status == 200 and r.corpo.count('type="radio"') == 1
    contato = re.search(r'name="contato" value="(\d+)"', r.corpo)
    assert contato
    r = enviar("/painel/esperando", acao="apagar", contato=contato[1])
    assert r.local == "/painel/esperando?feito=apagar"
    pagina = ver(r.local)
    assert "Contato apagado" in pagina and "Fictício 101" not in pagina
    assert "Carla Fictício 102" in pagina
    r = enviar("/painel/esperando", acao="apagar", contato=contato[1])
    assert r.status == 404
    r = enviar("/painel/esperando", acao="procurar", quem="Fictício")
    assert r.corpo.count('type="radio"') == 20 and "Há mais contatos" in r.corpo
    r = enviar("/painel/esperando", acao="procurar", quem="<i>5500900000999")
    assert r.status == 404 and "<i>" not in r.corpo
    for ruim in ({"acao": "x"}, {"acao": "apagar"}, {"acao": "apagar", "contato": "1 or 1=1"}):
        assert enviar("/painel/esperando", **ruim).status == 400
    # O registro diz que apagou, mas não quem.
    assert _eventos(admin_painel) == "contato:apagar"


async def _pendentes(motor: Motor, cfg: Config) -> int:
    resposta = await anyio.to_thread.run_sync(
        motor.executar,
        "a@exemplo.test",
        "dono",
        "conversas_pendentes",
        lambda _: Pedido("", lambda ler: ({"n": len(ler.esperas_abertas())}, 1)),
    )
    return int(resposta.dados["n"])


def test_apagar_pelo_painel_esvazia_a_memoria_do_conector(
    config: Config, admin_painel: Conn
) -> None:
    com_memoria = replace(config, cache_segundos=600)
    motor = Motor(com_memoria, carregar_sistema())
    with servidor_com_login(config, motor=motor) as mundo:
        dono = _dono(mundo)
        cookie = _sessao(mundo, dono)
        csrf = _csrf(_ver(mundo, "/painel/regras", cookie).corpo)
        antes = anyio.run(_pendentes, motor, com_memoria)
        contato = re.search(r"Cliente (\d+)</td>", _ver(mundo, "/painel/esperando", cookie).corpo)
        assert contato
        campos = {"csrf": csrf, "acao": "apagar", "contato": contato[1]}
        campos["codigo"] = codigo_celular(dono, mundo.relogio)
        assert _enviar(mundo, "/painel/esperando", cookie, campos).status == 303
        assert anyio.run(_pendentes, motor, com_memoria) == antes - 1


def test_diminuir_o_prazo_apaga_na_hora(tela: Any, admin_painel: Conn) -> None:
    ver, enviar = tela
    assert 'value="90"' in ver("/painel/atendimento")
    r = enviar("/painel/atendimento", guarda="7", dia_0="1", dia_4="1", abre="08:00", fecha="18:00")
    assert r.local == "/painel/atendimento?feito=horario"
    pagina = ver(r.local)
    assert 'value="7"' in pagina and 'value="08:00"' in pagina and pagina.count(" checked") == 2
    velha = admin_painel.execute(
        "select extract(epoch from min(quando))::float8 from mcp_conversas.mensagens"
    ).fetchone()
    assert velha is not None and time.time() - float(str(velha[0])) < 7.1 * 86400
    r = enviar("/painel/atendimento", guarda="999")
    assert r.status == 400 and "1 a 365" in r.corpo


def test_nome_com_codigo_vira_texto(mundo: ServidorLogin, tela: Any) -> None:
    from datetime import UTC, datetime

    from mcp_atendimento.avisos import Contato, Mensagem
    from mcp_atendimento.cofre import Cofre
    from mcp_atendimento.conversas import Conversas

    ver, _ = tela
    ligacao = Cofre(mundo.config).ligacao()
    assert ligacao is not None
    contato = Contato("BR.x", None, "<script>alert(1)</script>")
    quando = datetime.fromtimestamp(time.time() - 86400 * 9, UTC)
    Conversas(mundo.config).guardar(
        ligacao.numero_hash, [Mensagem("x1", quando, "cliente", contato)], 90
    )
    pagina = ver("/painel/esperando")
    assert "&lt;script&gt;" in pagina and "<script>alert" not in pagina
    assert "Não informado pela Meta" in pagina


def test_regra_criada_e_retirada(tela: Any) -> None:
    ver, enviar = tela
    assert enviar("/painel/regras", acao="salvar", titulo="Almoço", texto="12h <b>").status == 303
    pagina = ver("/painel/regras")
    assert "Almoço" in pagina and "12h &lt;b&gt;" in pagina
    ident = re.search(r'name="id" value="(\d+)"', pagina)
    assert ident
    assert enviar("/painel/regras", acao="retirar", id=ident[1]).status == 303
    assert "Almoço" not in ver("/painel/regras")
