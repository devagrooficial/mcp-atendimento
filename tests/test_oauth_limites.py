"""Contagem em janela de tempo (sem banco): enche, esvazia com o tempo e tem teto de chaves."""

from __future__ import annotations

import pytest

from mcp_atendimento import oauth_limites
from mcp_atendimento.oauth_limites import JanelaDeContagem


class Relogio:
    def __init__(self) -> None:
        self.agora = 1000.0

    def __call__(self) -> float:
        return self.agora


def test_enche_no_maximo_e_esvazia_com_o_tempo() -> None:
    relogio = Relogio()
    janela = JanelaDeContagem(3, 60, relogio)
    for _ in range(2):
        janela.registrar("a")
    assert not janela.cheia("a")
    janela.registrar("a")
    assert janela.cheia("a")
    assert not janela.cheia("b")
    relogio.agora += 61
    assert not janela.cheia("a")


def test_limpar_esvazia_so_a_chave() -> None:
    janela = JanelaDeContagem(1, 60, Relogio())
    janela.registrar("a")
    janela.registrar("b")
    janela.limpar("a")
    assert not janela.cheia("a")
    assert janela.cheia("b")


def test_numero_de_chaves_tem_teto(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(oauth_limites, "MAX_CHAVES", 3)
    janela = JanelaDeContagem(1, 60, Relogio())
    for i in range(10):
        janela.registrar(f"k{i}")
    assert len(janela._eventos) <= 3
