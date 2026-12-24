"""Lê o aviso (webhook) da Meta e tira dele só quem, quando e de que lado.

O texto, a mídia e o tipo de conteúdo são descartados aqui: nada disso sai deste arquivo. Campo
estranho é pulado; nenhum erro repete o que veio no aviso.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any, Literal

Lado = Literal["cliente", "empresa", "indefinido", "outro", "falhou"]
MAX_NOME = 120
# Não são uma mensagem nova que alguém precise responder.
SEM_CONVERSA = frozenset({"reaction", "edit", "revoke", "system", "request_welcome"})
SITUACOES = frozenset({"sent", "delivered", "read", "played"})


class AvisoInvalidoError(Exception):
    pass


@dataclass(frozen=True)
class Contato:
    usuario: str | None = field(repr=False)  # user_id da Meta
    telefone: str | None = field(repr=False)  # só algarismos
    nome: str | None = field(default=None, repr=False)


@dataclass(frozen=True)
class Mensagem:
    id: str
    quando: datetime
    lado: Lado
    contato: Contato
    # Recibo de leitura chega tarde: só completa o que já existe.
    nova: bool = True
    # Entrega e falha têm a hora do recibo, não a do envio: não provam mensagem nova.
    recibo: bool = False


@dataclass(frozen=True)
class Troca:
    """A pessoa mudou de telefone ou de identificação: continua sendo o mesmo contato."""

    antes: Contato
    depois: Contato


def assinatura_confere(corpo: bytes, cabecalho: str, segredo: str) -> bool:
    """Sobre os bytes como chegaram, antes de ler o JSON."""
    if not cabecalho.isascii():
        return False
    certa = "sha256=" + hmac.new(segredo.encode(), corpo, hashlib.sha256).hexdigest()
    return hmac.compare_digest(certa, cabecalho)


def _dict(bruto: object) -> dict[str, Any]:
    return bruto if isinstance(bruto, dict) else {}


def _itens(bruto: object) -> Iterator[dict[str, Any]]:
    if isinstance(bruto, list):
        yield from (i for i in bruto if isinstance(i, dict))


def _texto(bruto: object) -> str | None:
    return bruto if isinstance(bruto, str) else None


def _id(bruto: object, maximo: int = 300) -> str | None:
    if isinstance(bruto, str) and re.fullmatch(r"[\x21-\x7e]+", bruto) and len(bruto) <= maximo:
        return bruto
    return None


def _telefone(bruto: object) -> str | None:
    numeros = re.sub(r"[ +()-]", "", bruto) if isinstance(bruto, str) else ""
    return numeros if re.fullmatch(r"[0-9]{6,20}", numeros) else None


def _nome(bruto: object) -> str | None:
    if not isinstance(bruto, str):
        return None
    limpo = " ".join("".join(c if c.isprintable() else " " for c in bruto).split())
    return limpo[:MAX_NOME] or None


def _quando(bruto: object) -> datetime | None:
    texto = str(bruto) if isinstance(bruto, (str, int)) else ""
    if not re.fullmatch(r"[0-9]{9,11}", texto):
        return None
    return datetime.fromtimestamp(int(texto), UTC)


def _mensagem(bruta: dict[str, Any], lado: Lado, contato: Contato) -> Iterator[Mensagem]:
    ident, quando = _id(bruta.get("id")), _quando(bruta.get("timestamp"))
    if ident and quando and (contato.usuario or contato.telefone):
        yield Mensagem(ident, quando, lado, contato)


def _recebidas(valor: dict[str, Any], numero: str | None) -> Iterator[Mensagem | Troca]:
    nomes: dict[str, str | None] = {}
    for c in _itens(valor.get("contacts")):
        perfil = _dict(c.get("profile"))
        nome = _nome(perfil.get("name")) or _nome(perfil.get("username"))
        for chave in (_id(c.get("user_id")), _telefone(c.get("wa_id"))):
            if chave:
                nomes[chave] = nome
    for m in _itens(valor.get("messages")):
        usuario, telefone = _id(m.get("from_user_id")), _telefone(m.get("from"))
        if m.get("type") == "system":
            s = _dict(m.get("system"))
            yield Troca(
                Contato(_id(s.get("previous_user_id")) or usuario, telefone),
                Contato(_id(s.get("user_id")), _telefone(s.get("wa_id"))),
            )
        if (
            "group_id" in m
            or _texto(m.get("type")) in SEM_CONVERSA
            or (numero and telefone == numero)
        ):
            continue
        nome = nomes.get(usuario or "") or nomes.get(telefone or "")
        yield from _mensagem(m, "cliente", Contato(usuario, telefone, nome))


def _ecos(lista: object) -> Iterator[Mensagem]:
    """O que a empresa enviou pelo app (smb_message_echoes) ou por outro sistema (standby)."""
    for m in _itens(lista):
        corpo = _dict(m.get("message"))
        tipo = _texto(m.get("type")) or _texto(corpo.get("type"))
        grupo = "group_id" in m or "group" in (m.get("recipient_type"), corpo.get("recipient_type"))
        if grupo or tipo in SEM_CONVERSA:
            continue
        lado: Lado = "indefinido" if tipo == "template" or m.get("template") else "empresa"
        contato = Contato(
            _id(m.get("to_user_id")) or _id(corpo.get("recipient")),
            _telefone(m.get("to")) or _telefone(corpo.get("to")),
        )
        yield from _mensagem(m, lado, contato)


def _recibos(lista: object) -> Iterator[Mensagem]:
    """Recibo de algo enviado pela API: não traz o texto, mas diz que a empresa escreveu."""
    for s in _itens(lista):
        categoria = _texto(_dict(s.get("pricing")).get("category"))
        situacao = _texto(s.get("status"))
        if s.get("recipient_type") == "group" or (categoria or "").startswith("group_"):
            continue
        lado: Lado
        if situacao == "failed":
            lado = "falhou"
        elif situacao not in SITUACOES:
            continue
        elif categoria is None:
            lado = "indefinido"
        else:
            lado = "empresa" if categoria in ("service", "referral_conversion") else "outro"
        contato = Contato(_id(s.get("recipient_user_id")), _telefone(s.get("recipient_id")))
        nova = situacao not in ("read", "played")
        for m in _mensagem(s, lado, contato):
            yield replace(m, nova=nova, recibo=situacao != "sent")


def ler_aviso(corpo: bytes, numero_id: str) -> list[Mensagem | Troca]:
    """Só do número ligado. O resto (outros números, outros assuntos) é ignorado."""
    try:
        aviso = json.loads(corpo)
    except (ValueError, RecursionError):
        raise AvisoInvalidoError from None
    if not isinstance(aviso, dict):
        raise AvisoInvalidoError
    achados: list[Mensagem | Troca] = []
    if aviso.get("object") != "whatsapp_business_account":
        return achados
    for entrada in _itens(aviso.get("entry")):
        for mudanca in _itens(entrada.get("changes")):
            valor = _dict(mudanca.get("value"))
            dados = _dict(valor.get("metadata"))
            if dados.get("phone_number_id") != numero_id:
                continue
            campo = mudanca.get("field")
            if campo == "standby":
                valor = _dict(valor.get("standby"))
            if campo in ("messages", "standby"):
                achados += _recebidas(valor, _telefone(dados.get("display_phone_number")))
                achados += _recibos(valor.get("statuses"))
            if campo in ("smb_message_echoes", "standby"):
                achados += _ecos(valor.get("message_echoes"))
    return achados
