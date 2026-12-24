"""Logo, ícone e fontes da sysAlmeida, servidos pelo próprio conector.

As telas não buscam nada em outro site (a CSP aceita só 'self'), então a logo e as fontes
(Plus Jakarta Sans e JetBrains Mono, licença SIL OFL em `LICENCA-FONTES.txt`) moram dentro
do pacote. Só os nomes da lista abaixo são servidos: nada de caminho vindo de quem pede.
"""

from __future__ import annotations

from functools import cache
from pathlib import Path

from starlette.requests import Request
from starlette.responses import Response

PASTA = Path(__file__).parent / "marca_arquivos"

ARQUIVOS: dict[str, str] = {
    "logo-escuro.png": "image/png",
    "logo-claro.png": "image/png",
    "icone.png": "image/png",
    "jakarta.woff2": "font/woff2",
    "jetbrains-mono.woff2": "font/woff2",
}


@cache
def ler(nome: str) -> bytes:
    if nome not in ARQUIVOS:
        raise KeyError(nome)
    return (PASTA / nome).read_bytes()


def logo(prefixo: str) -> str:
    """A logo certa para o tema: letras brancas no escuro (padrão) e pretas no claro."""
    return (
        '<picture class="logo">'
        f'<source srcset="{prefixo}/logo-claro.png" media="(prefers-color-scheme: light)">'
        f'<img src="{prefixo}/logo-escuro.png" alt="sysAlmeida" width="139" height="28">'
        "</picture>"
    )


def icone(prefixo: str) -> str:
    return f'<link rel="icon" type="image/png" href="{prefixo}/icone.png">'


def resposta(nome: str) -> Response:
    """O arquivo pedido, se estiver na lista; senão, 404."""
    tipo = ARQUIVOS.get(nome)
    if tipo is None:
        return Response(status_code=404)
    return Response(
        ler(nome),
        media_type=tipo,
        headers={
            "Cache-Control": "public, max-age=86400",
            "X-Content-Type-Options": "nosniff",
        },
    )


async def servir(request: Request) -> Response:
    return resposta(str(request.path_params.get("nome", "")))
