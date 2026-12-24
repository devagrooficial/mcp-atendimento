"""Limite de perguntas por pessoa (por minuto e por dia), sempre com relógio fixo."""

from __future__ import annotations

import dataclasses
import json
import threading
import uuid
from collections import deque
from collections.abc import Iterator
from typing import Any

import psycopg
import pytest

from mcp_atendimento.config import Config, ConfigError, carregar
from mcp_atendimento.limites import Decisao, Limites, _falta, texto_espera
from mcp_atendimento.motor import Motor, Pedido, Resposta
from mcp_atendimento.servidor import formatar
from mcp_atendimento.sistema import ConfigSistema, carregar_sistema

Conn = psycopg.Connection[tuple[Any, ...]]

SIS = "empresa-ficticia"
HORA = 3600.0


class Relogio:
    def __init__(self) -> None:
        self.agora = 1000.0

    def __call__(self) -> float:
        return self.agora


# --- contagem por minuto (sem banco) ----------------------------------------------------------


def test_barra_a_chamada_extra_e_libera_depois_de_um_minuto() -> None:
    relogio = Relogio()
    limites = Limites(3, relogio=relogio)
    assert [limites.verificar(SIS, "ana").permitido for _ in range(3)] == [True, True, True]
    assert limites.verificar(SIS, "ana") == Decisao(False, "minuto", 60)
    relogio.agora += 59
    assert limites.verificar(SIS, "ana") == Decisao(False, "minuto", 1)
    relogio.agora += 1
    assert limites.verificar(SIS, "ana").permitido is True


def test_espera_e_ate_a_chamada_mais_antiga_sair_da_janela() -> None:
    relogio = Relogio()
    limites = Limites(3, relogio=relogio)
    for _ in range(3):
        assert limites.verificar(SIS, "ana").permitido
        relogio.agora += 10  # chamadas em 0, 10 e 20 s; agora são 30 s
    assert limites.verificar(SIS, "ana") == Decisao(False, "minuto", 30)
    relogio.agora += 30  # a de 0 s saiu: sobra espaço para uma só
    assert limites.verificar(SIS, "ana").permitido
    assert limites.verificar(SIS, "ana") == Decisao(False, "minuto", 10)


def test_tempo_fracionado_arredonda_a_espera_para_cima() -> None:
    relogio = Relogio()
    limites = Limites(1, relogio=relogio)
    assert limites.verificar(SIS, "ana").permitido
    relogio.agora += 0.4
    assert limites.verificar(SIS, "ana").espere_segundos == 60  # faltam 59,6 s


def test_chamada_barrada_nao_prolonga_o_bloqueio() -> None:
    relogio = Relogio()
    limites = Limites(1, relogio=relogio)
    assert limites.verificar(SIS, "ana").permitido
    for _ in range(10):
        relogio.agora += 5
        assert limites.verificar(SIS, "ana").permitido is False
    relogio.agora += 10  # 60 s depois da única chamada aceita
    assert limites.verificar(SIS, "ana").permitido is True


def test_cada_pessoa_tem_o_proprio_limite() -> None:
    limites = Limites(2, relogio=Relogio())
    assert limites.verificar(SIS, "ana").permitido and limites.verificar(SIS, "ana").permitido
    assert limites.verificar(SIS, "ana").permitido is False
    # A Ana travada não atrapalha ninguém.
    assert limites.verificar(SIS, "bia").permitido
    assert limites.verificar(SIS, "caio").permitido


def test_cada_sistema_tem_a_propria_conta() -> None:
    limites = Limites(1, relogio=Relogio())
    assert limites.verificar("sistema-a", "ana").permitido
    assert limites.verificar("sistema-a", "ana").permitido is False
    assert limites.verificar("sistema-b", "ana").permitido  # mesmo e-mail, outro sistema


def test_aceita_so_o_limite_mesmo_com_muitas_threads() -> None:
    limites = Limites(10, relogio=Relogio())
    resultados: list[bool] = []

    def chamar() -> None:
        resultados.append(limites.verificar(SIS, "ana").permitido)

    threads = [threading.Thread(target=chamar) for _ in range(60)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert resultados.count(True) == 10


@pytest.mark.parametrize(("minuto", "dia"), [(0, None), (-1, None), (5, 0), (5, -3)])
def test_limite_zero_ou_negativo_e_recusado(minuto: int, dia: int | None) -> None:
    with pytest.raises(ValueError, match="maiores que zero"):
        Limites(minuto, dia)


# --- teto por dia (sem banco) -----------------------------------------------------------------


def test_sem_teto_diario_so_vale_o_minuto() -> None:
    relogio = Relogio()
    limites = Limites(5, None, relogio)
    for _ in range(2000):
        assert limites.verificar(SIS, "ana").permitido
        relogio.agora += 20  # 3 por minuto: nunca passa de 5
    assert limites.por_dia is None


def test_teto_diario_barra_e_diz_quanto_esperar() -> None:
    relogio = Relogio()
    limites = Limites(100, 5, relogio)
    for _ in range(5):
        assert limites.verificar(SIS, "ana").permitido
        relogio.agora += HORA  # uma por hora: 0 h, 1 h, 2 h, 3 h, 4 h; agora são 5 h
    # A mais antiga (0 h) só sai da janela de 24 h em 19 h.
    assert limites.verificar(SIS, "ana") == Decisao(False, "dia", 19 * 3600)
    relogio.agora += 19 * HORA - 1
    assert limites.verificar(SIS, "ana") == Decisao(False, "dia", 1)
    relogio.agora += 1
    assert limites.verificar(SIS, "ana").permitido is True


def test_teto_diario_e_por_pessoa_e_por_sistema() -> None:
    limites = Limites(100, 2, Relogio())
    assert limites.verificar(SIS, "ana").permitido and limites.verificar(SIS, "ana").permitido
    assert limites.verificar(SIS, "ana").motivo == "dia"
    assert limites.verificar(SIS, "bia").permitido
    assert limites.verificar("outro-sistema", "ana").permitido


def test_chamada_barrada_pelo_dia_nao_gasta_o_minuto() -> None:
    relogio = Relogio()
    limites = Limites(2, 2, relogio)
    assert limites.verificar(SIS, "ana").permitido
    assert limites.verificar(SIS, "ana").permitido
    relogio.agora += 61  # o minuto liberou, o dia não
    for _ in range(5):
        assert limites.verificar(SIS, "ana").motivo == "dia"
    relogio.agora += 24 * HORA
    assert limites.verificar(SIS, "ana").permitido


def test_chamada_barrada_pelo_minuto_nao_gasta_o_dia() -> None:
    relogio = Relogio()
    limites = Limites(1, 3, relogio)
    assert limites.verificar(SIS, "ana").permitido
    for _ in range(20):
        assert limites.verificar(SIS, "ana").motivo == "minuto"
    relogio.agora += 61
    assert limites.verificar(SIS, "ana").permitido  # 2ª do dia
    relogio.agora += 61
    assert limites.verificar(SIS, "ana").permitido  # 3ª do dia
    relogio.agora += 61
    assert limites.verificar(SIS, "ana").motivo == "dia"


def test_se_os_dois_estouram_a_espera_e_a_do_mais_demorado() -> None:
    limites = Limites(1, 1, Relogio())
    assert limites.verificar(SIS, "ana").permitido
    assert limites.verificar(SIS, "ana") == Decisao(False, "dia", 24 * 3600)


@pytest.mark.parametrize(
    ("segundos", "texto"),
    [
        (-5, "1 segundo"),
        (0, "1 segundo"),
        (1, "1 segundo"),
        (45, "45 segundos"),
        (60, "1 minuto"),
        (61, "2 minutos"),
        (3599, "1 hora"),
        (3600, "1 hora"),
        (3601, "1 hora e 1 minuto"),
        (7200, "2 horas"),
        (19 * 3600 + 5 * 60, "19 horas e 5 minutos"),
        (24 * 3600, "24 horas"),
    ],
)
def test_texto_de_espera_em_palavras_simples(segundos: int, texto: str) -> None:
    assert texto_espera(segundos) == texto


# --- configuração (.env) ----------------------------------------------------------------------

BASE = {"MCP_REGISTRO_SENHA": "y"}


def test_padrao_e_30_por_minuto_e_sem_teto_diario() -> None:
    c = carregar(BASE)
    assert c.limite_por_minuto == 30
    assert c.limite_por_dia is None


def test_teto_diario_vem_do_env_e_vazio_desliga() -> None:
    assert carregar({**BASE, "MCP_LIMITE_POR_DIA": "200"}).limite_por_dia == 200
    assert carregar({**BASE, "MCP_LIMITE_POR_DIA": ""}).limite_por_dia is None
    assert carregar({**BASE, "MCP_LIMITE_POR_DIA": "  "}).limite_por_dia is None
    assert carregar({**BASE, "MCP_LIMITE_POR_MINUTO": "7"}).limite_por_minuto == 7


@pytest.mark.parametrize("valor", ["abc", "0", "-4", "1.5"])
def test_teto_diario_invalido_nao_sobe(valor: str) -> None:
    with pytest.raises(ConfigError, match="MCP_LIMITE_POR_DIA"):
        carregar({**BASE, "MCP_LIMITE_POR_DIA": valor})


def test_env_example_tem_so_os_nomes_dos_limites() -> None:
    from mcp_atendimento.config import RAIZ_PROJETO, ler_dotenv

    exemplo = ler_dotenv(RAIZ_PROJETO / ".env.example")
    assert exemplo["MCP_LIMITE_POR_MINUTO"] == "30"
    assert exemplo["MCP_LIMITE_POR_DIA"] == ""


# --- resposta do servidor ---------------------------------------------------------------------


def test_resposta_de_limite_leva_o_tempo_de_espera_em_segundos() -> None:
    barrada = json.loads(
        formatar(Resposta(ok=False, mensagem="espere", codigo="limite", espere_segundos=12), {})
    )
    assert barrada["motivo"] == "limite" and barrada["espere_segundos"] == 12
    outra = json.loads(formatar(Resposta(ok=False, mensagem="não", codigo="papel"), {}))
    assert "espere_segundos" not in outra


# --- no motor (usa o banco de teste) ----------------------------------------------------------


@pytest.fixture(scope="module")
def sistema() -> ConfigSistema:
    return carregar_sistema()


@pytest.fixture
def usuarios(admin: Conn) -> Iterator[list[str]]:
    nomes = [f"limite-{uuid.uuid4().hex[:8]}" for _ in range(2)]
    yield nomes
    admin.execute("delete from mcp_log.consultas where usuario = any(%s)", (nomes,))
    admin.commit()


def _log(admin: Conn, usuario: str) -> list[tuple[str, bool, str | None]]:
    admin.commit()
    return [
        (periodo, recusada, motivo)
        for periodo, recusada, motivo in admin.execute(
            "select periodo, recusada, motivo from mcp_log.consultas where usuario = %s order by id",
            (usuario,),
        ).fetchall()
    ]


def _perguntar(
    motor: Motor, usuario: str, periodo: str, lidas: list[str] | None = None
) -> Resposta:
    def calcular(_: object) -> tuple[dict[str, Any], int]:
        if lidas is not None:
            lidas.append(periodo)
        return {}, 0

    return motor.executar(usuario, "dono", "resumo_do_periodo", lambda _: Pedido(periodo, calcular))


def test_quem_estoura_nao_trava_os_outros(
    config: Config, sistema: ConfigSistema, admin: Conn, usuarios: list[str]
) -> None:
    ana, bia = usuarios
    relogio = Relogio()
    ex = Motor(dataclasses.replace(config, limite_por_minuto=2), sistema, relogio=relogio)
    assert _perguntar(ex, ana, "p1").ok
    assert _perguntar(ex, ana, "p2").ok
    barrada = _perguntar(ex, ana, "p3")
    assert not barrada.ok and barrada.codigo == "limite"
    assert barrada.espere_segundos == 60
    assert "(máximo 2 por minuto)" in barrada.mensagem
    assert "Espere 1 minuto" in barrada.mensagem
    assert _perguntar(ex, bia, "p1").ok  # a Bia segue normal
    relogio.agora += 61
    assert _perguntar(ex, ana, "p4").ok

    assert [(p, r) for p, r, _ in _log(admin, ana)] == [
        ("p1", False),
        ("p2", False),
        ("", True),
        ("p4", False),
    ]
    assert "Muitas perguntas" in (_log(admin, ana)[2][2] or "")
    assert [r for _, r, _ in _log(admin, bia)] == [False]


def test_mensagem_diz_quanto_esperar_no_minuto(
    config: Config, sistema: ConfigSistema, usuarios: list[str]
) -> None:
    relogio = Relogio()
    ex = Motor(dataclasses.replace(config, limite_por_minuto=1), sistema, relogio=relogio)
    assert _perguntar(ex, usuarios[0], "p1").ok
    relogio.agora += 25
    barrada = _perguntar(ex, usuarios[0], "p2")
    assert barrada.espere_segundos == 35
    assert "Espere 35 segundos" in barrada.mensagem


def test_teto_diario_no_motor_barra_registra_e_nao_le(
    config: Config,
    sistema: ConfigSistema,
    admin: Conn,
    usuarios: list[str],
) -> None:
    ana = usuarios[0]
    relogio = Relogio()
    com_teto = dataclasses.replace(config, limite_por_minuto=50, limite_por_dia=3)
    ex = Motor(com_teto, sistema, relogio=relogio)
    for n in range(3):
        assert _perguntar(ex, ana, f"p{n}").ok
        relogio.agora += 2 * HORA  # 0 h, 2 h e 4 h; agora são 6 h

    lidas: list[str] = []
    barrada = _perguntar(ex, ana, "p99", lidas)
    assert not barrada.ok and barrada.codigo == "limite"
    assert barrada.espere_segundos == 18 * 3600
    assert "3 perguntas por dia" in barrada.mensagem
    assert "Espere cerca de 18 horas" in barrada.mensagem
    assert lidas == []  # não chegou a ler nada

    relogio.agora += 18 * HORA
    assert _perguntar(ex, ana, "p100").ok
    log = _log(admin, ana)
    assert [(p, r) for p, r, _ in log] == [
        ("p0", False),
        ("p1", False),
        ("p2", False),
        ("", True),
        ("p100", False),
    ]
    assert "por dia" in (log[3][2] or "")


class _ContagemQuebrada(Limites):
    def verificar(self, sistema: str, usuario: str) -> Decisao:
        raise RuntimeError("contador quebrou com dado secreto-123")


def test_se_a_contagem_falhar_recusa_por_seguranca_e_registra_no_log(
    config: Config,
    sistema: ConfigSistema,
    admin: Conn,
    usuarios: list[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    ana = usuarios[0]
    lidas: list[str] = []
    ex = Motor(config, sistema, limites=_ContagemQuebrada(30))
    with caplog.at_level("ERROR", logger="mcp_atendimento.motor"):
        resposta = _perguntar(ex, ana, "p1", lidas)

    assert not resposta.ok and resposta.codigo == "limite"
    assert resposta.dados == {}
    assert "por segurança" in resposta.mensagem
    assert "RuntimeError" not in resposta.mensagem and "secreto" not in resposta.mensagem
    assert lidas == []  # nada foi lido
    assert "RuntimeError" in caplog.text and "secreto-123" not in caplog.text
    ((periodo, recusada, motivo),) = _log(admin, ana)
    assert periodo == "" and recusada is True
    assert "Não consegui conferir o limite" in (motivo or "")
    assert "secreto-123" not in (motivo or "")


def test_a_chave_da_contagem_usa_o_sistema_do_motor(
    config: Config, sistema: ConfigSistema, usuarios: list[str]
) -> None:
    visto: list[tuple[str, str]] = []

    class Espiao(Limites):
        def verificar(self, sistema: str, usuario: str) -> Decisao:
            visto.append((sistema, usuario))
            return super().verificar(sistema, usuario)

    ex = Motor(config, sistema, limites=Espiao(30))
    assert _perguntar(ex, usuarios[0], "p1").ok
    assert visto == [(sistema.sistema, usuarios[0])]


def test_hora_arredondada_pelo_banco_nao_passa_da_janela() -> None:
    assert _falta(deque([100.0000005]), 1, 60.0, 100.0) == 60
