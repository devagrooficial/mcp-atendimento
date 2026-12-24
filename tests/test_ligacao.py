"""A conferência da credencial, contra uma Meta de mentira neste computador."""

from __future__ import annotations

import hashlib
import hmac
import http.client
import http.server
import json
import re
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from mcp_atendimento.ligacao import LigacaoError, conferir_na_meta

TOKEN = "EAAficticio" + "x" * 40
CERTA = {"numero_id": "106540352242922", "token": TOKEN, "segredo_do_app": "0a" * 16}


class Meta:
    def __init__(self) -> None:
        self.status, self.corpo = 200, json.dumps({"id": CERTA["numero_id"]})
        self.pedidos: list[tuple[str, str, str]] = []
        meta = self

        class Atender(http.server.BaseHTTPRequestHandler):
            def _responder(self) -> None:
                meta.pedidos.append(
                    (self.command, self.path, self.headers.get("Authorization", ""))
                )
                self.send_response(meta.status)
                if meta.status == 302:
                    self.send_header("Location", "http://127.0.0.1:1/roubo")
                self.end_headers()
                self.wfile.write(meta.corpo.encode())

            do_GET = do_POST = _responder

            def log_message(self, *args: Any) -> None:
                return None

        self.servidor = http.server.HTTPServer(("127.0.0.1", 0), Atender)

    def conectar(self) -> http.client.HTTPConnection:
        return http.client.HTTPConnection("127.0.0.1", self.servidor.server_port, timeout=5)


@pytest.fixture
def meta() -> Iterator[Meta]:
    m = Meta()
    fio = threading.Thread(target=m.servidor.serve_forever, args=(0.05,), daemon=True)
    fio.start()
    yield m
    m.servidor.shutdown()
    m.servidor.server_close()


def test_credencial_certa_faz_um_so_pedido_de_leitura(meta: Meta) -> None:
    conferir_na_meta(CERTA, meta.conectar)
    # A prova deixa a Meta recusar uma chave secreta que não é a do mesmo app.
    prova = hmac.new(CERTA["segredo_do_app"].encode(), TOKEN.encode(), hashlib.sha256).hexdigest()
    caminho = f"/v27.0/106540352242922?fields=id&appsecret_proof={prova}"
    assert meta.pedidos == [("GET", caminho, f"Bearer {TOKEN}")]


@pytest.mark.parametrize(
    ("status", "corpo", "texto"),
    [
        (401, '{"error": {"code": 190, "message": "segredo"}}', "recusou"),
        (400, "{}", "recusou"),
        (302, "", "recusou"),
        (200, '{"id": "outro"}', "recusou"),
        (200, "<html>", "recusou"),
        (429, "{}", "não respondeu"),
        (500, "", "não respondeu"),
    ],
)
def test_recusa_sem_repetir_o_que_a_meta_disse(
    meta: Meta, status: int, corpo: str, texto: str
) -> None:
    meta.status, meta.corpo = status, corpo
    with pytest.raises(LigacaoError, match=texto) as erro:
        conferir_na_meta(CERTA, meta.conectar)
    assert "segredo" not in str(erro.value) and TOKEN not in str(erro.value)
    assert len(meta.pedidos) == 1  # nunca segue o redirecionamento


@pytest.mark.parametrize(
    "ruim",
    [
        {"numero_id": "+55 11 98765"},
        {"numero_id": "1/../me"},
        {"token": "curto"},
        {"token": TOKEN + "\r\nX: 1"},
        {"segredo_do_app": "xyz"},
    ],
)
def test_formato_errado_nem_chega_na_meta(meta: Meta, ruim: dict[str, str]) -> None:
    with pytest.raises(LigacaoError):
        conferir_na_meta({**CERTA, **ruim}, meta.conectar)
    assert meta.pedidos == []


def test_meta_fora_do_ar() -> None:
    with pytest.raises(LigacaoError, match="não respondeu"):
        conferir_na_meta(CERTA, lambda: http.client.HTTPConnection("127.0.0.1", 1, timeout=2))


def test_nao_existe_codigo_que_envie_mensagem() -> None:
    pasta = Path(__file__).parents[1] / "src" / "mcp_atendimento"
    codigo = {p.name: p.read_text(encoding="utf-8") for p in pasta.glob("*.py")}
    rede = re.compile(
        r"^\s*(?:from|import) (?:http|urllib\.request|httpx|requests|aiohttp|socket)\b", re.M
    )
    com_rede = [n for n, t in codigo.items() if rede.search(t)]
    assert com_rede == ["ligacao.py"]
    assert codigo["ligacao.py"].count(".request(") == 1
    assert '"POST"' not in codigo["ligacao.py"] and "/messages" not in "".join(codigo.values())
