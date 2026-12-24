"""As contas, com valores conferidos à mão."""

from __future__ import annotations

from datetime import date, datetime, time, timedelta

import pytest

from mcp_atendimento.calculos import (
    Atendimento,
    avisos_do_alcance,
    duracao,
    movimento_por_horario,
    pendentes,
    resumo,
    tempo_de_resposta,
)
from mcp_atendimento.exportar_log import FUSO
from mcp_atendimento.numeros import Alcance, Espera, Movimento
from mcp_atendimento.periodo import Periodo

# 2026-12-07 é uma segunda-feira.
SEG = datetime(2026, 12, 7, 10, tzinfo=FUSO)
P = Periodo(date(2026, 12, 7), date(2026, 12, 13))
TUDO = Alcance(SEG - timedelta(days=80), SEG, SEG)
COMERCIAL = Atendimento(90, (0, 1, 2, 3, 4), time(8), time(18))


def _espera(n: int, desde: datetime, minutos: int | None, mensagens: int = 1) -> Espera:
    fim = None if minutos is None else desde + timedelta(minutes=minutos)
    return Espera(n, desde, fim, mensagens)


@pytest.mark.parametrize(
    ("segundos", "texto"),
    [
        (0, "menos de 1 min"),
        (59, "menos de 1 min"),
        (60, "1 min"),
        (3600, "1 h"),
        (8100, "2 h 15 min"),
        (86400, "1 dia"),
        (2 * 86400 + 3 * 3600, "2 dias e 3 h"),
        (-5, "menos de 1 min"),
    ],
)
def test_duracao(segundos: int, texto: str) -> None:
    assert duracao(segundos)["texto"] == texto


def test_pendentes_conta_ordena_e_filtra() -> None:
    esperas = [
        _espera(1, SEG - timedelta(minutes=10), None),
        _espera(2, SEG - timedelta(hours=5), None, 3),
        _espera(3, SEG - timedelta(days=4), None),
        _espera(4, SEG - timedelta(hours=9), 5),
    ]
    dados, total = pendentes(esperas, TUDO, SEG, minimo_minutos=0, limite=2, com_lista=True)
    assert total == dados["esperando"] == 3 and dados["fora_da_lista"] == 1
    assert [i["cliente"] for i in dados["lista"]] == ["Cliente 3", "Cliente 2"]
    assert dados["lista"][1]["mensagens_sem_resposta"] == 3
    assert dados["maior_espera"]["texto"] == "4 dias"
    assert [f["quantas"] for f in dados["por_faixa"]] == [1, 0, 0, 1, 0, 1]
    dados, total = pendentes(esperas, TUDO, SEG, minimo_minutos=60, limite=9, com_lista=False)
    assert total == 2 and "lista" not in dados


def test_sem_resposta_da_empresa_nao_inventa_pendencia_nem_tempo() -> None:
    so_cliente = Alcance(SEG, SEG, None)
    esperas = [_espera(1, SEG, None)]
    dados, _ = pendentes(esperas, so_cliente, SEG, minimo_minutos=0, limite=9, com_lista=True)
    assert set(dados) == {"falta_dado"}
    assert set(tempo_de_resposta(esperas, so_cliente, P, COMERCIAL)[0]) == {"falta_dado"}
    dados, _ = resumo([Movimento(1, SEG, True)], so_cliente, P, None)
    assert dados["mensagens_enviadas"] is None and dados["mensagens_recebidas"] == 1


def test_sem_nada_guardado_todas_dizem_que_falta() -> None:
    nada = Alcance(None, None, None)
    for dados, _ in (
        pendentes([], nada, SEG, minimo_minutos=0, limite=9, com_lista=True),
        resumo([], nada, P, None),
        tempo_de_resposta([], nada, P, COMERCIAL),
        movimento_por_horario([], nada, P, COMERCIAL),
    ):
        assert set(dados) == {"falta_dado"}


def test_avisa_quando_as_respostas_pararam_de_chegar() -> None:
    assert avisos_do_alcance(TUDO) == [] and avisos_do_alcance(Alcance(SEG, SEG, None)) == []
    parou = Alcance(SEG, SEG, SEG - timedelta(days=4), 2)
    resposta, sem_classe = avisos_do_alcance(parou)
    assert "03/12/2026" in resposta and "2 mensagem(ns)" in sem_classe


def test_resumo_compara_so_com_periodo_todo_guardado() -> None:
    agora = [Movimento(1, SEG, True), Movimento(1, SEG, False), Movimento(2, SEG, True)]
    antes = Periodo(date(2026, 11, 30), date(2026, 12, 6))
    velho = [Movimento(3, SEG - timedelta(days=7), True)]
    dados, _ = resumo(agora, TUDO, P, (antes, velho))
    assert (dados["conversas"], dados["mensagens_recebidas"], dados["mensagens_enviadas"]) == (
        2,
        2,
        1,
    )
    assert dados["comparacao"]["variacao"] == {
        "conversas": "100,0%",
        "mensagens_recebidas": "100,0%",
        "mensagens_enviadas": None,
    }
    curto = Alcance(SEG - timedelta(days=3), SEG, SEG)
    dados, _ = resumo(agora, curto, P, (antes, velho))
    assert "falta_dado" in dados["comparacao"] and "variacao" not in dados["comparacao"]


def test_periodo_que_comeca_antes_do_guardado_avisa() -> None:
    curto = Alcance(SEG, SEG, SEG)
    dados, _ = resumo([Movimento(1, SEG, True)], curto, P, None)
    assert "07/12/2026 10:00" in dados["periodo_incompleto"]
    assert "periodo_incompleto" not in resumo([Movimento(1, SEG, True)], TUDO, P, None)[0]


def test_tempo_de_resposta_com_e_sem_horario() -> None:
    sexta = datetime(2026, 12, 11, 17, tzinfo=FUSO)
    esperas = [
        _espera(1, SEG, 10),
        _espera(2, SEG, 30),
        # Sexta 17h até segunda 9h: 64 h corridas, 1 h + 1 h dentro do horário.
        _espera(3, sexta, 64 * 60),
        _espera(4, SEG, None),
    ]
    dados, total = tempo_de_resposta(esperas, TUDO, P, COMERCIAL)
    assert total == 4 and (dados["respondidas"], dados["ainda_sem_resposta"]) == (3, 1)
    assert dados["mediana"]["minutos"] == 30 and dados["maior"]["minutos"] == 64 * 60
    assert dados["mediana_no_horario_de_atendimento"]["minutos"] == 30
    assert COMERCIAL.segundos_abertos(sexta, sexta + timedelta(hours=64)) == 2 * 3600
    dados, _ = tempo_de_resposta(esperas, TUDO, P, Atendimento())
    assert "Não informado" in dados["horario_de_atendimento"]


def test_movimento_usa_a_hora_de_brasilia_e_so_conta_cliente() -> None:
    movimento = [
        Movimento(1, SEG, True),
        Movimento(2, SEG, True),
        Movimento(2, SEG, False),
        Movimento(3, SEG.replace(hour=22), True),
        Movimento(3, SEG + timedelta(days=5), True),
    ]
    dados, total = movimento_por_horario(movimento, TUDO, P, COMERCIAL)
    assert total == dados["mensagens_recebidas"] == 4
    assert dados["por_hora"][10] == {"quando": "10h", "mensagens": 3}
    assert dados["pico_por_hora"] == ["10h"] and dados["pico_por_dia_da_semana"] == ["segunda"]
    assert dados["fora_do_horario_de_atendimento"] == 2
