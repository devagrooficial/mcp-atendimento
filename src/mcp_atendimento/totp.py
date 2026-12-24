"""Segundo fator de login: código do celular (TOTP, RFC 6238) e códigos de recuperação.

Regras:
- Código de 6 dígitos, passo de 30 s, janela de ±1 passo (aceita o código anterior e o seguinte).
- Um código já usado não vale de novo: quem chama guarda o último passo aceito.
- O segredo só é guardado cifrado (Fernet, chave MCP_CHAVE_TOTP). Sem chave válida nada é
  cifrado e nada é guardado: a operação para com uma mensagem clara.
- Segredo, endereço otpauth:// e códigos de recuperação nunca vão para log nem para erro.
"""

from __future__ import annotations

import hmac
import re
import secrets

import pyotp
from cryptography.fernet import Fernet, InvalidToken

INTERVALO = 30
DIGITOS = 6
JANELA = 1
QUANTIDADE_CODIGOS_RECUPERACAO = 8
EMISSOR = "mcp-atendimento"

# Sem 0/O e 1/I para ninguém errar ao digitar um código escrito no papel.
_ALFABETO_RECUPERACAO = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
_TAMANHO_RECUPERACAO = 10
_CODIGO_TOTP = re.compile(r"[0-9]{6}")

COMANDO_NOVA_CHAVE = (
    'uv run python -c "from cryptography.fernet import Fernet; '
    'print(Fernet.generate_key().decode())"'
)


class TotpError(Exception):
    """Não foi possível usar o segundo fator (chave ausente ou inválida, cifra que não abre)."""


class CifraSegredo:
    """Cifra e decifra o segredo TOTP com a chave do .env."""

    def __init__(self, chave: str) -> None:
        if not chave.strip():
            raise TotpError(
                "Falta a variável de ambiente MCP_CHAVE_TOTP, e sem ela não guardo o segredo do "
                "código do celular. Nada foi criado. Gere uma chave com o comando abaixo e "
                f"cole no .env:\n  {COMANDO_NOVA_CHAVE}"
            )
        try:
            self._fernet = Fernet(chave.strip().encode("ascii"))
        except (ValueError, TypeError, UnicodeEncodeError) as erro:
            raise TotpError(
                "MCP_CHAVE_TOTP não é uma chave válida (precisa ser uma chave Fernet: 32 bytes "
                "em base64). Nada foi criado. Gere uma nova com:\n"
                f"  {COMANDO_NOVA_CHAVE}"
            ) from erro

    def cifrar(self, segredo: str) -> str:
        return self._fernet.encrypt(segredo.encode("ascii")).decode("ascii")

    def decifrar(self, token: str) -> str:
        try:
            return self._fernet.decrypt(token.encode("ascii")).decode("ascii")
        except (InvalidToken, UnicodeError) as erro:
            raise TotpError(
                "Não consegui abrir o segredo do código do celular guardado no banco. "
                "A chave MCP_CHAVE_TOTP do .env não é a mesma que cifrou. "
                "Confira a chave; se ela se perdeu, refaça o 2FA de cada pessoa."
            ) from erro


def novo_segredo() -> str:
    """Segredo aleatório de 160 bits em base32 (o formato dos apps de celular)."""
    return pyotp.random_base32()


def endereco_otpauth(segredo: str, email: str, emissor: str = EMISSOR) -> str:
    """O otpauth:// que vira QR code ou é colado no app. Contém o segredo: mostrar uma vez só."""
    totp = pyotp.TOTP(segredo, digits=DIGITOS, interval=INTERVALO)
    return totp.provisioning_uri(name=email, issuer_name=emissor)


def passo_de(agora: float) -> int:
    return int(agora // INTERVALO)


def codigo_do_passo(segredo: str, passo: int) -> str:
    """Código de 6 dígitos de um passo (usado nos testes e na conferência)."""
    return pyotp.TOTP(segredo, digits=DIGITOS, interval=INTERVALO).generate_otp(passo)


def passo_aceito(
    segredo: str, codigo: str, agora: float, ultimo_passo: int | None = None
) -> int | None:
    """Devolve o passo do código se ele vale agora, ou None.

    Vale se for certo, estiver na janela de ±1 passo e for de um passo MAIOR que o último
    já aceito (assim o mesmo código nunca entra duas vezes).
    """
    codigo = codigo.strip()
    if not _CODIGO_TOTP.fullmatch(codigo):
        return None
    atual = passo_de(agora)
    achado: int | None = None
    for passo in range(atual - JANELA, atual + JANELA + 1):
        # Confere os três passos sempre, sem parar no primeiro, para gastar o mesmo tempo.
        if hmac.compare_digest(codigo_do_passo(segredo, passo), codigo):
            achado = passo
    if achado is None or (ultimo_passo is not None and achado <= ultimo_passo):
        return None
    return achado


def gerar_codigos_recuperacao(quantidade: int = QUANTIDADE_CODIGOS_RECUPERACAO) -> list[str]:
    """Códigos de uso único no formato XXXXX-XXXXX, sorteados com `secrets`."""
    codigos: set[str] = set()
    while len(codigos) < quantidade:
        bruto = "".join(secrets.choice(_ALFABETO_RECUPERACAO) for _ in range(_TAMANHO_RECUPERACAO))
        codigos.add(f"{bruto[:5]}-{bruto[5:]}")
    return sorted(codigos, key=lambda _: secrets.randbits(32))


def normalizar_codigo_recuperacao(texto: str) -> str | None:
    """Tira espaços e hífen e põe em maiúsculas. None se não parece um código de recuperação."""
    limpo = re.sub(r"[\s-]", "", texto).upper()
    if len(limpo) != _TAMANHO_RECUPERACAO or any(c not in _ALFABETO_RECUPERACAO for c in limpo):
        return None
    return limpo
