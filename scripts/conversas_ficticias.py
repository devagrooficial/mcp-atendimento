"""Manda conversas INVENTADAS para o conector deste computador, como a Meta mandaria.

    MCP_SEGREDO_DEMO=FICTICIA-... uv run python scripts/conversas_ficticias.py

Antes, ligue o "WhatsApp fictício" no painel com o número 100000000000001 e a mesma
chave. Só fala com localhost. Nomes e telefones não existem: o DDD 00 não é usado no Brasil.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import random
import time
import urllib.request
from collections.abc import Iterator
from typing import Any

NOMES = ("Ana", "Bruno", "Carla", "Davi", "Elisa", "Fábio", "Gina", "Hugo", "Iara", "Jonas")
TEXTOS = ("Oi, vocês têm este produto?", "Qual o prazo de entrega?", "Bom dia!", "Ainda tem vaga?")
NUMERO = "100000000000001"


def aviso(campo: str, valor: dict[str, Any], numero: str = NUMERO) -> dict[str, Any]:
    dados = {"display_phone_number": "550000000000", "phone_number_id": numero}
    valor = {"messaging_product": "whatsapp", "metadata": dados, **valor}
    return {
        "object": "whatsapp_business_account",
        "entry": [{"id": "1", "changes": [{"field": campo, "value": valor}]}],
    }


def recebida(pessoa: int, quando: float, ident: str, numero: str = NUMERO) -> dict[str, Any]:
    usuario, telefone = f"BR.{pessoa:012d}", f"5500{900000000 + pessoa}"
    nome = f"{NOMES[pessoa % len(NOMES)]} Fictício {pessoa}"
    texto = TEXTOS[pessoa % len(TEXTOS)]
    return aviso(
        "messages",
        {
            "contacts": [{"profile": {"name": nome}, "wa_id": telefone, "user_id": usuario}],
            "messages": [
                {
                    "from": telefone,
                    "from_user_id": usuario,
                    "id": ident,
                    "timestamp": str(int(quando)),
                    "type": "text",
                    "text": {"body": texto},
                }
            ],
        },
        numero,
    )


def enviada(pessoa: int, quando: float, ident: str, numero: str = NUMERO) -> dict[str, Any]:
    eco = {
        "from": "550000000000",
        "to": f"5500{900000000 + pessoa}",
        "to_user_id": f"BR.{pessoa:012d}",
        "id": ident,
        "timestamp": str(int(quando)),
        "type": "text",
        "text": {"body": "Claro, já respondo."},
    }
    return aviso("smb_message_echoes", {"message_echoes": [eco]}, numero)


def gerar(agora: float, numero: str = NUMERO, dias: int = 60) -> Iterator[dict[str, Any]]:
    """Dois meses de atendimento inventado, sempre igual, com alguns clientes sem resposta."""
    sorte = random.Random(20261224)  # noqa: S311 (dado de demonstração)
    n = 0
    for dia in range(dias, 0, -1):
        for _ in range(sorte.randint(3, 9)):
            n += 1
            pessoa = sorte.randint(1, 80)
            quando = agora - dia * 86400 + sorte.randint(0, 80000)
            yield recebida(pessoa, quando, f"wamid.demo-c{n}", numero)
            if sorte.random() < 0.95:
                demora = sorte.choice((120, 400, 1500, 5000, 20000))
                resposta = min(quando + demora, agora - 60)
                yield enviada(pessoa, resposta, f"wamid.demo-e{n}", numero)
    for i, espera in enumerate((600, 2700, 9000, 30000, 100000)):
        yield recebida(101 + i, agora - espera, f"wamid.demo-p{i}", numero)


def assinar(corpo: bytes, segredo: str) -> str:
    return "sha256=" + hmac.new(segredo.encode(), corpo, hashlib.sha256).hexdigest()


def main() -> int:
    p = argparse.ArgumentParser(description="Conversas inventadas para o conector local.")
    p.add_argument("--porta", type=int, default=8768)
    p.add_argument("--numero", default=NUMERO)
    args = p.parse_args()
    segredo = os.environ.get("MCP_SEGREDO_DEMO", "")
    if not segredo.startswith("FICTICIA-"):
        raise SystemExit("Preencha MCP_SEGREDO_DEMO com a chave FICTICIA-... usada no painel.")
    total = 0
    for item in gerar(time.time(), args.numero):
        corpo = json.dumps(item).encode()
        pedido = urllib.request.Request(  # noqa: S310 (endereço fixo, local)
            f"http://127.0.0.1:{args.porta}/webhook/whatsapp",
            data=corpo,
            headers={
                "Content-Type": "application/json",
                "X-Hub-Signature-256": assinar(corpo, segredo),
            },
        )
        urllib.request.urlopen(pedido, timeout=10).close()  # noqa: S310
        total += 1
    print(f"{total} avisos inventados enviados.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
