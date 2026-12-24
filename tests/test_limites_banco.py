"""Limite de perguntas guardado no banco: vale depois de reiniciar o conector."""

from __future__ import annotations

import threading
import time
import uuid
from collections.abc import Iterator
from dataclasses import replace

import psycopg
import pytest

from mcp_atendimento.banco import _conectar_admin
from mcp_atendimento.config import Config, ambiente
from mcp_atendimento.limites import JANELA_DIA, LimitesNoBanco
from mcp_atendimento.motor import Motor, Pedido, Resposta
from mcp_atendimento.sistema import carregar_sistema

Conn = psycopg.Connection[tuple[object, ...]]


class Relogio:
    def __init__(self) -> None:
        self.agora = time.time()

    def __call__(self) -> float:
        return self.agora


@pytest.fixture
def admin_limite(banco_teste: str) -> Iterator[Conn]:
    with _conectar_admin(ambiente(), banco_teste) as conn:
        conn.autocommit = True
        conn.execute("truncate mcp_log.limite_perguntas")
        yield conn
        conn.execute("truncate mcp_log.limite_perguntas")
        conn.execute("delete from mcp_log.consultas where usuario like 'limite-%@exemplo.test'")


def _pessoa() -> str:
    return f"limite-{uuid.uuid4().hex[:8]}@exemplo.test"


def _limites(
    config: Config, relogio: Relogio, minuto: int, dia: int | None = None
) -> LimitesNoBanco:
    return LimitesNoBanco(replace(config, limite_por_minuto=minuto, limite_por_dia=dia), relogio)


def test_barra_no_limite_e_libera_depois_de_um_minuto(config: Config, admin_limite: Conn) -> None:
    relogio, pessoa = Relogio(), _pessoa()
    limites = _limites(config, relogio, 3)
    assert [limites.verificar("s", pessoa).permitido for _ in range(3)] == [True] * 3
    barrada = limites.verificar("s", pessoa)
    assert (barrada.permitido, barrada.motivo) == (False, "minuto")
    assert 1 <= barrada.espere_segundos <= 60
    relogio.agora += 59
    assert not limites.verificar("s", pessoa).permitido
    relogio.agora += 2
    assert limites.verificar("s", pessoa).permitido


def test_reiniciar_o_conector_nao_zera_a_contagem(config: Config, admin_limite: Conn) -> None:
    relogio, pessoa = Relogio(), _pessoa()
    antes = _limites(config, relogio, 2)
    assert antes.verificar("s", pessoa).permitido
    assert antes.verificar("s", pessoa).permitido
    # "Reiniciou": outro objeto, sem memória nenhuma do anterior.
    depois = _limites(config, relogio, 2)
    assert not depois.verificar("s", pessoa).permitido
    relogio.agora += 61
    assert depois.verificar("s", pessoa).permitido


def test_chamada_barrada_nao_conta(config: Config, admin_limite: Conn) -> None:
    relogio, pessoa = Relogio(), _pessoa()
    limites = _limites(config, relogio, 1)
    assert limites.verificar("s", pessoa).permitido
    for _ in range(10):
        assert not limites.verificar("s", pessoa).permitido
    assert admin_limite.execute("select count(*) from mcp_log.limite_perguntas").fetchone() == (1,)
    relogio.agora += 61
    assert limites.verificar("s", pessoa).permitido


def test_cada_pessoa_e_cada_sistema_tem_a_sua_conta(config: Config, admin_limite: Conn) -> None:
    relogio, ana, bia = Relogio(), _pessoa(), _pessoa()
    limites = _limites(config, relogio, 1)
    assert limites.verificar("s1", ana).permitido
    assert not limites.verificar("s1", ana).permitido
    assert limites.verificar("s1", bia).permitido
    assert limites.verificar("s2", ana).permitido


def test_limite_por_dia_e_janela_de_24_horas(config: Config, admin_limite: Conn) -> None:
    relogio, pessoa = Relogio(), _pessoa()
    limites = _limites(config, relogio, 100, 3)
    for _ in range(3):
        assert limites.verificar("s", pessoa).permitido
        relogio.agora += 3600
    barrada = limites.verificar("s", pessoa)
    assert (barrada.permitido, barrada.motivo) == (False, "dia")
    assert 0 < barrada.espere_segundos <= JANELA_DIA
    relogio.agora += barrada.espere_segundos
    assert limites.verificar("s", pessoa).permitido


def test_a_tabela_nao_guarda_e_mail_nem_sql(config: Config, admin_limite: Conn) -> None:
    relogio, pessoa = Relogio(), _pessoa()
    assert _limites(config, relogio, 5).verificar("empresa-ficticia", pessoa).permitido
    linhas = admin_limite.execute("select row_to_json(l)::text from mcp_log.limite_perguntas l")
    texto = str(linhas.fetchall())
    assert pessoa not in texto and "exemplo.test" not in texto and "logistica" not in texto
    chave = admin_limite.execute("select chave from mcp_log.limite_perguntas").fetchone()
    assert chave == (LimitesNoBanco.chave("empresa-ficticia", pessoa),)


def test_linhas_velhas_sao_apagadas(config: Config, admin_limite: Conn) -> None:
    relogio = Relogio()
    antiga = _limites(config, relogio, 5, 50)
    assert antiga.verificar("s", _pessoa()).permitido
    relogio.agora += JANELA_DIA + 5
    # Outra pessoa pergunta um dia depois: a faxina leva embora a linha vencida da primeira.
    assert _limites(config, relogio, 5, 50).verificar("s", _pessoa()).permitido
    assert admin_limite.execute("select count(*) from mcp_log.limite_perguntas").fetchone() == (1,)


def test_pedidos_ao_mesmo_tempo_nao_passam_do_limite(config: Config, admin_limite: Conn) -> None:
    relogio, pessoa = Relogio(), _pessoa()
    resultados: list[bool] = []
    trava = threading.Lock()

    def perguntar() -> None:
        permitido = _limites(config, relogio, 4).verificar("s", pessoa).permitido
        with trava:
            resultados.append(permitido)

    fios = [threading.Thread(target=perguntar) for _ in range(8)]
    for fio in fios:
        fio.start()
    for fio in fios:
        fio.join(timeout=30)
    assert sorted(resultados) == [False] * 4 + [True] * 4


def _perguntar(motor: Motor, pessoa: str) -> Resposta:
    return motor.executar(
        pessoa, "dono", "resumo_do_periodo", lambda _: Pedido("", lambda _: ({}, 0))
    )


def test_motor_usa_o_limite_do_banco_por_padrao(config: Config, admin_limite: Conn) -> None:
    pessoa = _pessoa()
    pouco = replace(config, limite_por_minuto=2)
    sistema = carregar_sistema()
    for _ in range(2):
        assert _perguntar(Motor(pouco, sistema), pessoa).ok
    # Um motor novo (conector reiniciado) continua barrando.
    barrada = _perguntar(Motor(pouco, sistema), pessoa)
    assert not barrada.ok and barrada.codigo == "limite"
    assert "por minuto" in barrada.mensagem


def test_sem_conseguir_contar_a_pergunta_e_recusada(config: Config, admin_limite: Conn) -> None:
    quebrado = LimitesNoBanco(replace(config, pg_port=1), Relogio())
    with pytest.raises(psycopg.Error):
        quebrado.verificar("s", _pessoa())
    resposta = _perguntar(Motor(config, carregar_sistema(), limites=quebrado), _pessoa())
    assert not resposta.ok and resposta.codigo == "limite"
    assert "psycopg" not in resposta.mensagem.lower()


@pytest.mark.parametrize(("minuto", "dia"), [(0, None), (-1, None), (5, 0)])
def test_limite_invalido_nao_sobe(config: Config, minuto: int, dia: int | None) -> None:
    with pytest.raises(ValueError, match="maiores que zero"):
        LimitesNoBanco(replace(config, limite_por_minuto=minuto, limite_por_dia=dia))


def test_permissoes_do_contador(admin_limite: Conn) -> None:
    def pode(role: str, tabela: str, acao: str) -> bool:
        linha = admin_limite.execute(
            "select has_table_privilege(%s, %s, %s)", (role, tabela, acao)
        ).fetchone()
        return bool(linha and linha[0])

    contador = "mcp_log.limite_perguntas"
    assert [pode("atend_registro", contador, a) for a in ("select", "insert", "delete")] == [
        True
    ] * 3
    assert not pode("atend_registro", contador, "update")
    assert not pode("atend_registro", contador, "truncate")
    for role in ("atend_auth", "atend_relatorio", "atend_config"):
        for acao in ("select", "insert", "update", "delete"):
            assert not pode(role, contador, acao), (role, acao)
    # O log de consultas continua só com INSERT para o registro.
    assert pode("atend_registro", "mcp_log.consultas", "insert")
    for acao in ("select", "update", "delete"):
        assert not pode("atend_registro", "mcp_log.consultas", acao)
