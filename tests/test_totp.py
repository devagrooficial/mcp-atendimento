"""Código do celular (TOTP) e códigos de recuperação, sem banco, com relógio fixo.

Os valores de referência vêm do anexo B da RFC 6238 (segredo "12345678901234567890").
"""

from __future__ import annotations

import base64

import pytest
from cryptography.fernet import Fernet

from apoio_totp import CHAVE_TESTE
from mcp_atendimento.totp import (
    CifraSegredo,
    TotpError,
    codigo_do_passo,
    endereco_otpauth,
    gerar_codigos_recuperacao,
    normalizar_codigo_recuperacao,
    novo_segredo,
    passo_aceito,
    passo_de,
)

SEGREDO_RFC = base64.b32encode(b"12345678901234567890").decode()
AGORA = 1_111_111_109.0  # código certo neste instante: 081804


@pytest.mark.parametrize(
    ("segundos", "esperado"),
    [
        (59, "287082"),
        (1_111_111_109, "081804"),
        (1_111_111_111, "050471"),
        (1_234_567_890, "005924"),
        (2_000_000_000, "279037"),
        (20_000_000_000, "353130"),
    ],
)
def test_bate_com_os_valores_da_rfc_6238(segundos: int, esperado: str) -> None:
    assert codigo_do_passo(SEGREDO_RFC, passo_de(segundos)) == esperado
    assert passo_aceito(SEGREDO_RFC, esperado, segundos) == passo_de(segundos)


def test_codigo_certo_e_aceito() -> None:
    assert passo_aceito(SEGREDO_RFC, "081804", AGORA) == passo_de(AGORA)


@pytest.mark.parametrize("codigo", ["000000", "081805", "123456", "81804", "0818044"])
def test_codigo_errado_e_recusado(codigo: str) -> None:
    assert passo_aceito(SEGREDO_RFC, codigo, AGORA) is None


@pytest.mark.parametrize("codigo", ["", "abcdef", "08180 4", "٠٨١٨٠٤", "081804\n081804", "+81804"])
def test_formato_estranho_e_recusado(codigo: str) -> None:
    assert passo_aceito(SEGREDO_RFC, codigo, AGORA) is None


def test_espacos_nas_pontas_sao_tolerados() -> None:
    assert passo_aceito(SEGREDO_RFC, " 081804 ", AGORA) is not None


def test_janela_aceita_um_passo_para_cada_lado() -> None:
    passo = passo_de(AGORA)
    anterior = codigo_do_passo(SEGREDO_RFC, passo - 1)
    seguinte = codigo_do_passo(SEGREDO_RFC, passo + 1)
    assert passo_aceito(SEGREDO_RFC, anterior, AGORA) == passo - 1
    assert passo_aceito(SEGREDO_RFC, seguinte, AGORA) == passo + 1


def test_codigo_vencido_e_recusado() -> None:
    passo = passo_de(AGORA)
    velho = codigo_do_passo(SEGREDO_RFC, passo - 2)
    futuro = codigo_do_passo(SEGREDO_RFC, passo + 2)
    assert passo_aceito(SEGREDO_RFC, velho, AGORA) is None
    assert passo_aceito(SEGREDO_RFC, futuro, AGORA) is None
    # O que valia há 3 minutos não vale agora.
    assert passo_aceito(SEGREDO_RFC, "081804", AGORA + 180) is None


def test_codigo_vale_ate_o_fim_da_janela_e_nao_depois() -> None:
    codigo = codigo_do_passo(SEGREDO_RFC, 100)
    assert passo_aceito(SEGREDO_RFC, codigo, 100 * 30) == 100
    assert passo_aceito(SEGREDO_RFC, codigo, 101 * 30 + 29) == 100  # último segundo da janela
    assert passo_aceito(SEGREDO_RFC, codigo, 102 * 30) is None
    assert passo_aceito(SEGREDO_RFC, codigo, 99 * 30) == 100  # ±1 vale para os dois lados
    assert passo_aceito(SEGREDO_RFC, codigo, 98 * 30 + 29) is None


def test_codigo_reutilizado_e_recusado() -> None:
    passo = passo_aceito(SEGREDO_RFC, "081804", AGORA)
    assert passo is not None
    assert passo_aceito(SEGREDO_RFC, "081804", AGORA, ultimo_passo=passo) is None
    # Um código mais velho que o último aceito também não volta a valer.
    velho = codigo_do_passo(SEGREDO_RFC, passo - 1)
    assert passo_aceito(SEGREDO_RFC, velho, AGORA, ultimo_passo=passo) is None
    # Um mais novo ainda vale.
    novo = codigo_do_passo(SEGREDO_RFC, passo + 1)
    assert passo_aceito(SEGREDO_RFC, novo, AGORA, ultimo_passo=passo) == passo + 1


def test_segredo_de_outra_pessoa_nao_serve() -> None:
    outro = novo_segredo()
    assert passo_aceito(outro, "081804", AGORA) is None


def test_segredo_novo_e_aleatorio_e_longo() -> None:
    segredos = {novo_segredo() for _ in range(20)}
    assert len(segredos) == 20
    assert all(len(s) >= 32 and s.isalnum() and s.upper() == s for s in segredos)


def test_endereco_otpauth() -> None:
    uri = endereco_otpauth(SEGREDO_RFC, "maria@exemplo.test")
    assert uri.startswith("otpauth://totp/")
    assert f"secret={SEGREDO_RFC}" in uri
    assert "issuer=mcp-atendimento" in uri
    assert "maria%40exemplo.test" in uri


# --- cifra do segredo ---


def test_cifra_ida_e_volta_e_nao_deixa_o_segredo_a_vista() -> None:
    cifra = CifraSegredo(CHAVE_TESTE)
    segredo = novo_segredo()
    token = cifra.cifrar(segredo)
    assert segredo not in token
    assert token != segredo
    assert cifra.decifrar(token) == segredo
    assert cifra.cifrar(segredo) != token  # cada cifra sai diferente


def test_chave_errada_nao_abre_o_segredo() -> None:
    token = CifraSegredo(CHAVE_TESTE).cifrar(novo_segredo())
    outra = CifraSegredo(Fernet.generate_key().decode())
    with pytest.raises(TotpError, match="MCP_CHAVE_TOTP"):
        outra.decifrar(token)


def test_token_adulterado_nao_abre() -> None:
    cifra = CifraSegredo(CHAVE_TESTE)
    token = cifra.cifrar(novo_segredo())
    with pytest.raises(TotpError):
        cifra.decifrar(token[:-4] + ("AAAA" if not token.endswith("AAAA") else "BBBB"))
    with pytest.raises(TotpError):
        cifra.decifrar("isto-nao-e-um-token")


@pytest.mark.parametrize("chave", ["", "   "])
def test_sem_chave_para_e_explica_como_gerar(chave: str) -> None:
    with pytest.raises(TotpError) as achado:
        CifraSegredo(chave)
    assert "MCP_CHAVE_TOTP" in str(achado.value)
    assert "Fernet.generate_key" in str(achado.value)


@pytest.mark.parametrize("chave", ["curta", "x" * 44, "çççç", base64.b64encode(b"x" * 16).decode()])
def test_chave_invalida_para_e_explica(chave: str) -> None:
    with pytest.raises(TotpError, match="não é uma chave válida") as achado:
        CifraSegredo(chave)
    assert chave not in str(achado.value)


# --- códigos de recuperação ---


def test_gera_8_codigos_diferentes_no_formato_certo() -> None:
    codigos = gerar_codigos_recuperacao()
    assert len(codigos) == 8
    assert len(set(codigos)) == 8
    for codigo in codigos:
        assert len(codigo) == 11
        assert codigo[5] == "-"
        assert normalizar_codigo_recuperacao(codigo) == codigo.replace("-", "")


def test_codigos_novos_nao_repetem_os_de_antes() -> None:
    assert not set(gerar_codigos_recuperacao()) & set(gerar_codigos_recuperacao())


@pytest.mark.parametrize(
    ("texto", "esperado"),
    [
        ("abcde-fghjk", "ABCDEFGHJK"),
        ("  ABCDE FGHJK ", "ABCDEFGHJK"),
        ("abcdefghjk", "ABCDEFGHJK"),
        ("ABCDE-FGHJ", None),
        ("ABCDE-FGHJKL", None),
        ("ABCDE-FGHJ0", None),  # 0 não existe no alfabeto
        ("", None),
        ("081804", None),
        ("ABCDE-FGHJ\u00e7", None),
    ],
)
def test_normaliza_codigo_de_recuperacao(texto: str, esperado: str | None) -> None:
    assert normalizar_codigo_recuperacao(texto) == esperado
