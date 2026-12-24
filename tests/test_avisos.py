"""O leitor dos avisos da Meta: tira só quem, quando e de que lado; o texto morre aqui."""

from __future__ import annotations

import json
from dataclasses import asdict
from typing import Any

import pytest
from conversas_ficticias import NUMERO, assinar, aviso, enviada, recebida

from mcp_atendimento.avisos import (
    AvisoInvalidoError,
    Contato,
    Mensagem,
    Troca,
    assinatura_confere,
    ler_aviso,
)

QUANDO = 1_798_000_000


def _ler(item: Any, numero: str = NUMERO) -> list[Any]:
    return list(ler_aviso(json.dumps(item).encode(), numero))


def _mensagem(**campos: Any) -> dict[str, Any]:
    base = {"from": "5500900000001", "id": "wamid.x", "timestamp": str(QUANDO), "type": "text"}
    return aviso("messages", {"messages": [{**base, **campos}]})


def _status(**campos: Any) -> list[Any]:
    base = {"id": "wamid.s", "timestamp": str(QUANDO), "recipient_id": "5500900000001"}
    return _ler(aviso("messages", {"statuses": [{**base, **campos}]}))


def test_mensagem_do_cliente_sem_o_texto() -> None:
    (m,) = _ler(recebida(7, QUANDO, "wamid.a"))
    assert isinstance(m, Mensagem) and m.lado == "cliente" and m.quando.timestamp() == QUANDO
    assert m.contato == Contato("BR.000000000007", "5500900000007", "Hugo Fictício 7")
    assert "entrega" not in str(asdict(m)) and "body" not in str(asdict(m))


def test_telefone_pode_faltar_e_a_chave_e_o_user_id() -> None:
    item = _mensagem(from_user_id="BR.1")
    del item["entry"][0]["changes"][0]["value"]["messages"][0]["from"]
    (m,) = _ler(item)
    assert (m.contato.usuario, m.contato.telefone) == ("BR.1", None)


@pytest.mark.parametrize("tipo", ["reaction", "edit", "revoke", "system", "request_welcome"])
def test_reacao_edicao_e_apagada_nao_sao_mensagem_nova(tipo: str) -> None:
    assert not [a for a in _ler(_mensagem(type=tipo)) if isinstance(a, Mensagem)]


@pytest.mark.parametrize("tipo", ["audio", "image", "sticker", "unsupported", "order", None])
def test_qualquer_outro_tipo_conta_como_mensagem(tipo: str | None) -> None:
    assert len(_ler(_mensagem(type=tipo))) == 1


def test_grupo_e_outro_numero_da_empresa_sao_ignorados() -> None:
    assert _ler(_mensagem(group_id="g1")) == []
    assert _ler(recebida(1, QUANDO, "wamid.a"), "999999") == []
    assert _status(status="sent", recipient_type="group") == []
    assert _status(status="delivered", pricing={"category": "group_service"}) == []


def test_troca_de_telefone_vira_troca() -> None:
    sistema = {"type": "user_changed_number", "wa_id": "5500900000099", "user_id": "BR.9"}
    (t,) = _ler(_mensagem(type="system", system={**sistema, "previous_user_id": "BR.1"}))
    assert t == Troca(Contato("BR.1", "5500900000001"), Contato("BR.9", "5500900000099"))


def test_eco_do_aplicativo_e_do_standby_sao_da_empresa() -> None:
    (m,) = _ler(enviada(7, QUANDO, "wamid.b"))
    assert (m.lado, m.contato.telefone) == ("empresa", "5500900000007")
    eco = {
        "id": "wamid.c",
        "timestamp": str(QUANDO),
        "message": {"to": "+55 (00) 90000-0007", "type": "text", "text": {"body": "segredo"}},
    }
    (m,) = _ler(aviso("standby", {"standby": {"message_echoes": [eco]}}))
    assert (m.lado, m.contato.telefone) == ("empresa", "5500900000007")
    eco["message"] = {"recipient": "BR.7", "type": "template"}
    (m,) = _ler(aviso("standby", {"standby": {"message_echoes": [eco]}}))
    assert (m.lado, m.contato.usuario) == ("indefinido", "BR.7")


@pytest.mark.parametrize(
    ("campos", "lado", "nova"),
    [
        ({"status": "sent"}, "indefinido", True),
        ({"status": "sent", "pricing": {"category": "service"}}, "empresa", True),
        ({"status": "delivered", "pricing": {"category": "marketing"}}, "outro", True),
        ({"status": "delivered", "pricing": {"category": "utility"}}, "outro", True),
        ({"status": "read", "pricing": {"category": "service"}}, "empresa", False),
        ({"status": "failed"}, "falhou", True),
    ],
)
def test_recibo_diz_o_lado_sem_inventar(campos: dict[str, Any], lado: str, nova: bool) -> None:
    (m,) = _status(**campos)
    assert (m.lado, m.nova) == (lado, nova)
    assert m.recibo is (campos["status"] != "sent")


def test_recibo_desconhecido_e_ignorado() -> None:
    assert _status(status="outro") == [] and _status() == []


@pytest.mark.parametrize("corpo", [b"", b"{", b"[]", b"1", b"\xff\xfe", b"[" * 100_000])
def test_corpo_que_nao_e_aviso(corpo: bytes) -> None:
    with pytest.raises(AvisoInvalidoError):
        ler_aviso(corpo, NUMERO)


@pytest.mark.parametrize(
    "campos",
    [
        {"timestamp": "ontem"},
        {"timestamp": "٣٣٣٣٣٣٣٣٣٣"},
        {"timestamp": True},
        {"id": None},
        {"id": "x" * 400},
        {"id": "a b"},
        {"from": {"a": 1}},
        {"from": "abc"},
    ],
)
def test_campo_estranho_e_pulado_sem_erro(campos: dict[str, Any]) -> None:
    assert _ler(_mensagem(**campos)) == []


def test_tipo_estranho_em_campo_de_lista_nao_derruba() -> None:
    for ruim in ([], {}, 3):
        assert len(_ler(_mensagem(type=ruim))) == 1
        assert _status(status=ruim) == []
        assert _status(status="sent", pricing={"category": ruim})[0].lado == "indefinido"
        eco = {"id": "a", "timestamp": str(QUANDO), "to": "5500900000001", "type": ruim}
        assert len(_ler(aviso("smb_message_echoes", {"message_echoes": [eco]}))) == 1


def test_contato_nao_aparece_no_repr() -> None:
    (m,) = _ler(recebida(7, QUANDO, "wamid.a"))
    assert "Hugo" not in repr(m) and "900000007" not in repr(m) and "BR.0" not in repr(m)


def test_estrutura_estranha_nao_derruba() -> None:
    for entrada in (None, 1, [1], [{"changes": 3}], [{"changes": [{"value": []}]}]):
        assert _ler({"object": "whatsapp_business_account", "entry": entrada}) == []
    assert _ler({"object": "page"}) == []


def test_nome_perde_caracteres_invisiveis_e_tem_limite() -> None:
    item = recebida(7, QUANDO, "wamid.a")
    item["entry"][0]["changes"][0]["value"]["contacts"][0]["profile"]["name"] = (
        "A\u202e\x00na " + "x" * 300
    )
    (m,) = _ler(item)
    assert m.contato.nome is not None and m.contato.nome.startswith("A na x")
    assert len(m.contato.nome) == 120


def test_assinatura_vale_sobre_os_bytes_recebidos() -> None:
    corpo = '{"a": "é"}'.encode()
    certa = assinar(corpo, "chave")
    assert assinatura_confere(corpo, certa, "chave")
    assert not assinatura_confere(corpo + b" ", certa, "chave")
    assert not assinatura_confere(corpo, certa, "outra")
    assert not assinatura_confere(corpo, "sha256=ç", "chave")
