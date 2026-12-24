"""O endereço que a Meta chama: assinatura, verificação, repetição e registro das recusas."""

from __future__ import annotations

import json
import socket
import time
import urllib.parse
from collections.abc import Iterator
from dataclasses import replace

import psycopg
import pytest
from conversas_ficticias import assinar, enviada, recebida
from cryptography.fernet import Fernet

from apoio_login import (
    CHAVE_DO_APP,
    Resposta,
    ServidorLogin,
    ligar_whatsapp,
    pedir,
    servidor_com_login,
)
from mcp_atendimento import seguranca
from mcp_atendimento import webhook as modulo
from mcp_atendimento.cofre import Cofre
from mcp_atendimento.config import Config
from mcp_atendimento.conversas import Conversas

Conn = psycopg.Connection[tuple[object, ...]]
PESSOA = 777


@pytest.fixture(scope="module")
def mundo(config: Config, banco_teste: str) -> Iterator[ServidorLogin]:
    with servidor_com_login(config) as servidor:
        yield servidor


@pytest.fixture(autouse=True)
def limpo(mundo: ServidorLogin, admin: Conn, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setattr(modulo, "SEGUNDOS_DA_LIGACAO", 0.0)
    monkeypatch.setattr(seguranca, "INTERVALO_DO_WEBHOOK", 0.0)
    admin.execute("delete from mcp_log.seguranca")
    admin.commit()
    yield
    admin.execute("delete from mcp_conversas.contatos where telefone_hash = %s", (_hash(mundo),))
    admin.commit()
    ligar_whatsapp(mundo.config)


def _hash(mundo: ServidorLogin) -> str | None:
    return Conversas(mundo.config)._hash("telefone", f"5500{900000000 + PESSOA}")


def _enviar(mundo: ServidorLogin, corpo: bytes, assinatura: str | None) -> Resposta:
    cab = {} if assinatura is None else {"X-Hub-Signature-256": assinatura}
    return pedir(mundo.base + "/webhook/whatsapp", metodo="POST", corpo_json=corpo, cabecalhos=cab)


def _corpo(ident: str = "wamid.w1", segundos: int = 90) -> bytes:
    return json.dumps(recebida(PESSOA, time.time() - segundos, ident)).encode()


def _guardadas(mundo: ServidorLogin) -> int:
    ligacao = Cofre(mundo.config).ligacao()
    assert ligacao is not None
    lista, _, _ = Conversas(mundo.config).esperando(ligacao.numero_hash, 90)
    return next((e.mensagens for e in lista if e.telefone.endswith(str(PESSOA))), 0)


def _ataques(admin: Conn) -> list[tuple[object, ...]]:
    linhas = admin.execute("select canal, ataque from mcp_log.seguranca order by id").fetchall()
    admin.commit()
    return linhas


def test_mensagem_assinada_entra_uma_vez_e_a_resposta_tira_da_espera(
    mundo: ServidorLogin, admin: Conn
) -> None:
    corpo = _corpo()
    for _ in range(2):
        assert _enviar(mundo, corpo, assinar(corpo, CHAVE_DO_APP)).status == 200
    assert _guardadas(mundo) == 1
    eco = json.dumps(enviada(PESSOA, time.time() - 5, "wamid.w2")).encode()
    assert _enviar(mundo, eco, assinar(eco, CHAVE_DO_APP)).status == 200
    assert _guardadas(mundo) == 0 and _ataques(admin) == []


def test_assinatura_errada_e_recusada_e_registrada(mundo: ServidorLogin, admin: Conn) -> None:
    corpo = _corpo()
    assert _enviar(mundo, corpo, assinar(corpo, "FICTICIA-outra")).status == 403
    assert _enviar(mundo, corpo, None).status == 403
    assert _enviar(mundo, corpo + b" ", assinar(corpo, CHAVE_DO_APP)).status == 403
    assert _guardadas(mundo) == 0
    nomes = _ataques(admin)
    assert ("webhook", "webhook:assinatura_invalida") in nomes
    assert ("webhook", "webhook:sem_assinatura") in nomes


def test_aviso_ilegivel_mas_assinado_nao_volta_para_sempre(mundo: ServidorLogin) -> None:
    for corpo in (b"{", b"[]", b'{"object": "page"}'):
        assert _enviar(mundo, corpo, assinar(corpo, CHAVE_DO_APP)).status == 200


def _cru(mundo: ServidorLogin, cabecalhos: str, corpo: bytes = b"") -> bytes:
    """Fala direto no soquete: o servidor pode responder antes de o corpo terminar."""
    with socket.create_connection(("127.0.0.1", mundo.config.http_porta), timeout=10) as s:
        s.sendall(
            f"POST /webhook/whatsapp HTTP/1.1\r\nHost: x\r\n{cabecalhos}\r\n".encode() + corpo
        )
        return s.recv(200)


def test_corpo_grande_demais(mundo: ServidorLogin) -> None:
    assinatura = "X-Hub-Signature-256: sha256=" + "0" * 64
    resposta = _cru(mundo, f"{assinatura}\r\nContent-Length: {3 * 1024 * 1024 + 1}\r\n")
    assert b" 413 " in resposta


def test_sem_assinatura_e_barrado_antes_de_ler_o_corpo(mundo: ServidorLogin) -> None:
    # O corpo prometido nunca chega: se o servidor esperasse por ele, não haveria resposta.
    assert b" 403 " in _cru(mundo, "Content-Length: 3000000\r\n")


def test_corpo_aos_poucos_e_desligado(
    mundo: ServidorLogin, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(modulo, "SEGUNDOS_PARA_CHEGAR", 0.3)
    assinatura = "X-Hub-Signature-256: sha256=" + "0" * 64
    assert b" 408 " in _cru(mundo, f"{assinatura}\r\nContent-Length: 1000\r\n", b"{")
    corpo = _corpo()  # e a vaga volta para quem é de verdade
    assert _enviar(mundo, corpo, assinar(corpo, CHAVE_DO_APP)).status == 200


def test_enxurrada_falsa_nao_vai_ao_banco_nem_enche_o_registro(
    mundo: ServidorLogin, admin: Conn, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(modulo, "SEGUNDOS_DA_LIGACAO", 60.0)
    monkeypatch.setattr(seguranca, "INTERVALO_DO_WEBHOOK", 60.0)
    corpo = _corpo()
    assert _enviar(mundo, corpo, assinar(corpo, CHAVE_DO_APP)).status == 200
    idas: list[int] = []
    original = Cofre._ler_ligacao
    monkeypatch.setattr(Cofre, "_ler_ligacao", lambda s: (idas.append(1), original(s))[1])
    for n in range(15):
        assert _enviar(mundo, corpo, "sha256=" + f"{n:064x}").status == 403
    assert idas == [] and len(_ataques(admin)) <= 1


def test_chave_do_env_trocada_nao_perde_aviso(config: Config) -> None:
    trocada = replace(config, chave_ligacao=Fernet.generate_key().decode())
    corpo = _corpo()
    with servidor_com_login(trocada) as mundo:
        assert _enviar(mundo, corpo, assinar(corpo, CHAVE_DO_APP)).status == 503


def test_desligado_recusa_e_nao_guarda(mundo: ServidorLogin, admin: Conn) -> None:
    Cofre(mundo.config).desligar()
    corpo = _corpo()
    assert _enviar(mundo, corpo, assinar(corpo, CHAVE_DO_APP)).status == 403
    assert _ataques(admin) == [("webhook", "webhook:sem_ligacao")]
    ligar_whatsapp(mundo.config)
    assert _guardadas(mundo) == 0


def test_banco_fora_do_ar_pede_para_a_meta_mandar_de_novo(config: Config, admin: Conn) -> None:
    quebrado = replace(config, conversas_senha="senha-errada-de-teste")
    corpo = _corpo()
    with servidor_com_login(quebrado) as mundo:
        assert _enviar(mundo, corpo, assinar(corpo, CHAVE_DO_APP)).status == 503
    assert _ataques(admin) == []


def _verificar(mundo: ServidorLogin, **campos: str) -> Resposta:
    codigo = Cofre(mundo.config).abrir().codigo_de_verificacao
    q = {"hub.mode": "subscribe", "hub.verify_token": codigo, "hub.challenge": "1158201444"}
    q |= {k.replace("_", ".", 1): v for k, v in campos.items()}
    return pedir(f"{mundo.base}/webhook/whatsapp?{urllib.parse.urlencode(q)}")


def test_verificacao_devolve_o_desafio_so_com_o_codigo_certo(mundo: ServidorLogin) -> None:
    certa = _verificar(mundo)
    assert (certa.status, certa.corpo) == (200, "1158201444")
    assert certa.cabecalhos["Content-Type"].startswith("text/plain")
    assert _verificar(mundo, hub_verify_token="errado").status == 403
    assert _verificar(mundo, hub_verify_token="çé").status == 403
    assert _verificar(mundo, hub_mode="outro").status == 403
    assert _verificar(mundo, hub_challenge="<script>alert(1)</script>").status == 403
