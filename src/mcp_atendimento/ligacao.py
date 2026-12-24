"""Os tipos de ligação com o WhatsApp e como cada um confere a credencial.

`meta` usa só a API oficial (Graph API) e só um GET, que lê o cadastro do número. Não existe aqui,
e não deve existir, nenhum pedido que envie mensagem.
"""

from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import re
import ssl
from collections.abc import Callable, Mapping
from dataclasses import dataclass

SERVIDOR = "graph.facebook.com"
VERSAO = "v27.0"
ESPERA = 10
MAX_RESPOSTA = 64 * 1024
Credencial = Mapping[str, str]
Conectar = Callable[[], http.client.HTTPConnection]


class LigacaoError(Exception):
    """Mensagem nossa: nunca traz o texto da Meta nem o que foi digitado."""


@dataclass(frozen=True)
class Campo:
    nome: str
    rotulo: str
    ajuda: str = ""
    segredo: bool = True
    guardar: bool = True


@dataclass(frozen=True)
class TipoDeLigacao:
    codigo: str
    nome: str
    campos: tuple[Campo, ...]
    conferir: Callable[[Credencial], None]


def _conectar() -> http.client.HTTPConnection:
    # http.client não segue redirecionamento: o token nunca vai para outro endereço.
    return http.client.HTTPSConnection(
        SERVIDOR, timeout=ESPERA, context=ssl.create_default_context()
    )


def _formato(c: Credencial) -> None:
    if not re.fullmatch(r"[0-9]{5,25}", c["numero_id"]):
        raise LigacaoError("A identificação do número tem só algarismos. Copie do painel da Meta.")


def conferir_na_meta(c: Credencial, conectar: Conectar = _conectar) -> None:
    _formato(c)
    if not re.fullmatch(r"[0-9a-fA-F]{32}", c["segredo_do_app"]):
        raise LigacaoError("A chave secreta do app tem 32 letras e números. Copie de novo.")
    if not re.fullmatch(r"[\x21-\x7e]{20,1000}", c["token"]):
        raise LigacaoError("O token está incompleto ou tem espaço no meio. Copie de novo.")
    # A prova faz a Meta conferir se a chave secreta é a do mesmo app do token.
    prova = hmac.new(c["segredo_do_app"].encode(), c["token"].encode(), hashlib.sha256).hexdigest()
    conexao = conectar()
    try:
        conexao.request(
            "GET",
            f"/{VERSAO}/{c['numero_id']}?fields=id&appsecret_proof={prova}",
            headers={"Authorization": f"Bearer {c['token']}", "Accept": "application/json"},
        )
        resposta = conexao.getresponse()
        status, corpo = resposta.status, resposta.read(MAX_RESPOSTA)
    except (OSError, http.client.HTTPException):
        raise LigacaoError("A Meta não respondeu agora. Tente de novo em alguns minutos.") from None
    finally:
        conexao.close()
    try:
        dados = json.loads(corpo)
    except (ValueError, RecursionError):
        dados = None
    if status == 200 and isinstance(dados, dict) and dados.get("id") == c["numero_id"]:
        return
    if status == 429 or status >= 500:
        raise LigacaoError("A Meta não respondeu agora. Tente de novo em alguns minutos.")
    raise LigacaoError(
        "A Meta recusou esta credencial. Confira o número, o token e a chave secreta."
    )


def _conferir_ficticia(c: Credencial) -> None:
    _formato(c)
    if not c["segredo_do_app"].startswith("FICTICIA-"):
        raise LigacaoError("A ligação fictícia só aceita uma chave que comece com FICTICIA-.")


_NUMERO = Campo(
    "numero_id",
    "Identificação do número de telefone",
    "No painel da Meta, em WhatsApp, Configuração da API. Não é o número do telefone.",
    segredo=False,
)
META = TipoDeLigacao(
    "meta",
    "WhatsApp Business (API oficial da Meta)",
    (
        _NUMERO,
        Campo(
            "token",
            "Token de acesso",
            "Serve só para conferir agora. O conector não guarda o token.",
            guardar=False,
        ),
        Campo("segredo_do_app", "Chave secreta do app", "Em Configurações do app, Básico."),
    ),
    conferir_na_meta,
)
FICTICIA = TipoDeLigacao(
    "ficticia",
    "WhatsApp fictício (demonstração)",
    (_NUMERO, Campo("segredo_do_app", "Chave secreta do app", "Comece com FICTICIA-.")),
    _conferir_ficticia,
)
