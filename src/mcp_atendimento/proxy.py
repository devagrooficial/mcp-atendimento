"""Endereço de verdade de quem acessa, quando o conector fica atrás do Caddy na VPS.

Atrás do proxy, todo pedido chega de 127.0.0.1 e o bloqueio por origem (20 falhas, 30 registros
por hora) contaria todo mundo junto. Com `MCP_PROXY_CONFIAVEL=1`, e só para pedidos que chegam de
127.0.0.1 ou ::1, a origem passa a ser o último endereço de `X-Forwarded-For`, que é o que o Caddy
viu. O Caddy troca o `X-Forwarded-For` que vem de fora pelo endereço real (ele não confia em
proxies que não foram configurados), então o último item não pode ser inventado por quem acessa.
Sem a variável, nada muda: a origem é sempre quem abriu a conexão.
"""

from __future__ import annotations

import ipaddress

from starlette.types import ASGIApp, Receive, Scope, Send

LOCAIS = frozenset({"127.0.0.1", "::1"})


def endereco_real(cliente: str, cabecalho: str | None) -> str:
    """Último endereço válido do X-Forwarded-For se a conexão veio do proxy local."""
    if cliente not in LOCAIS or not cabecalho:
        return cliente
    ultimo = cabecalho.rsplit(",", 1)[-1].strip()
    try:
        return str(ipaddress.ip_address(ultimo))
    except ValueError:
        return cliente


class ProxyConfiavel:
    """Middleware ASGI: ajusta `scope["client"]` antes de qualquer outra parte do app ler."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and scope.get("client"):
            host, porta = scope["client"]
            valores = [v for k, v in scope.get("headers", []) if k == b"x-forwarded-for"]
            cabecalho = valores[-1].decode("latin-1") if valores else None
            real = endereco_real(str(host), cabecalho)
            if real != host:
                scope = {**scope, "client": (real, porta)}
        await self.app(scope, receive, send)
