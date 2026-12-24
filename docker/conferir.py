"""Abre um comando MCP por stdio, confere as cinco ferramentas e a resposta sem banco.

Uso: python3 docker/conferir.py docker run -i --rm mcp-atendimento
"""

import json
import os
import subprocess
import sys
import threading
from typing import Any

ESPERADAS = {
    "conversas_pendentes",
    "resumo_do_periodo",
    "tempo_de_resposta",
    "movimento_por_horario",
    "regras_da_empresa",
}

processo = subprocess.Popen(sys.argv[1:], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)  # noqa: S603
threading.Timer(60, processo.kill).start()
assert processo.stdin and processo.stdout  # noqa: S101
entrada, saida = processo.stdin, processo.stdout


def mandar(**mensagem: Any) -> None:
    entrada.write(json.dumps({"jsonrpc": "2.0", **mensagem}) + "\n")
    entrada.flush()


def pedir(numero: int, metodo: str, **parametros: Any) -> dict[str, Any]:
    mandar(id=numero, method=metodo, params=parametros)
    for linha in saida:
        resposta: dict[str, Any] = json.loads(linha)
        if resposta.get("id") == numero:
            return resposta
    print(f"O conector fechou sem responder a {metodo}.")
    sys.stdout.flush()
    os._exit(1)


cliente = {"name": "conferencia", "version": "1"}
inicio = pedir(1, "initialize", protocolVersion="2025-06-18", capabilities={}, clientInfo=cliente)
print("Iniciou:", inicio["result"]["serverInfo"]["name"])
mandar(method="notifications/initialized")
nomes = {f["name"] for f in pedir(2, "tools/list")["result"]["tools"]}
print("Ferramentas:", sorted(nomes))
chamada = pedir(3, "tools/call", name="conversas_pendentes", arguments={})
texto = chamada["result"]["content"][0]["text"]
print("Chamada sem banco:", texto)
sys.stdout.flush()
processo.kill()
os._exit(0 if nomes == ESPERADAS and not json.loads(texto)["ok"] else 1)
