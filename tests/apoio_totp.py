"""Ajudas dos testes do 2FA: chave de teste e leitura do que o comando imprime."""

from __future__ import annotations

import re
import time

from cryptography.fernet import Fernet

from mcp_atendimento.totp import codigo_do_passo, passo_de

CHAVE_TESTE = Fernet.generate_key().decode()


def segredo_impresso(saida: str) -> str:
    achado = re.search(r"Chave para digitar: ([A-Z2-7]+)", saida)
    assert achado, "o comando não mostrou a chave do app"
    return achado.group(1)


def codigo_do_app(saida: str, agora: float | None = None) -> str:
    """O código que o app do celular mostraria agora, a partir do que o comando imprimiu."""
    relogio = time.time() if agora is None else agora
    return codigo_do_passo(segredo_impresso(saida), passo_de(relogio))


def codigos_de_recuperacao(saida: str) -> list[str]:
    return re.findall(r"^\s+\d\. ([A-Z2-9]{5}-[A-Z2-9]{5})$", saida, flags=re.MULTILINE)
