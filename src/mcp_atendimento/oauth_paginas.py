"""Telas do login do conector: 1 Entrar (e-mail, senha e código), 2 Confirmar, 3 Conectado.

O desenho fica em `oauth_visual.py`. O JavaScript só embeleza (botão carregando, troca para
código de recuperação): tudo funciona sem ele.

Passo 2: só depois de senha e código certos a pessoa vê o que o aplicativo vai poder ver e
autoriza ou nega. O código de autorização só nasce nessa confirmação, e quem entrou fica
guardado no pedido (nunca vem do formulário). O retorno ao aplicativo é uma página (200) com
atalho e redirecionamento em 2 s, e não um 303 depois do POST: assim a CSP `form-action 'self'`
não bloqueia a volta para o site do aplicativo.

Proteções:
- CSRF: sorteio por pedido; vai em campo escondido e em cookie (HttpOnly, SameSite=Strict) e
  precisa bater com os dois e com o hash guardado no banco.
- Cabeçalhos: sem cache, sem iframe, sem Referer, CSP com `default-src 'self'` (estilo e script
  só os do próprio conector, nada inline), `form-action 'self'` e `base-uri 'none'`.
- O erro é sempre o mesmo ("e-mail, senha ou código incorreto"), seja qual for a parte errada.
- Máximo de 5 tentativas por pedido de login; depois a pessoa recomeça pelo aplicativo.
- Máximo de 5 falhas em 15 minutos por e-mail e de 20 por origem, guardadas no banco (ver
  `bloqueio.py`); passou disso, o login é recusado sem nem conferir a senha, mesmo se o conector
  reiniciar. Só 4 conferências de senha ao mesmo tempo.
- Nada que a pessoa digitou (senha, código, e-mail) vai para log.
"""

from __future__ import annotations

import logging
import secrets
from typing import Any
from urllib.parse import urlparse

import anyio.to_thread
import psycopg
from mcp.server.auth.provider import construct_redirect_uri
from starlette.requests import Request
from starlette.responses import HTMLResponse, Response

from mcp_atendimento.bloqueio import Bloqueio, Fator, minutos_para_mensagem
from mcp_atendimento.oauth_armazem import (
    MAX_TENTATIVAS_LOGIN,
    TTL_PEDIDO,
    ArmazemOAuth,
    hash_valor,
)
from mcp_atendimento.oauth_provedor import CAMINHO_LOGIN
from mcp_atendimento.oauth_visual import (
    CAMINHO_CSS,
    CAMINHO_JS,
    CSS,
    JS,
    html_conectado,
    html_confirmar,
    html_erro,
    html_login,
    html_recusado,
)
from mcp_atendimento.sistema import ConfigSistema
from mcp_atendimento.totp import TotpError
from mcp_atendimento.usuarios import CadastroUsuarios

_logger = logging.getLogger("mcp_atendimento.oauth")

MAX_CORPO_LOGIN = 16 * 1024
_LIMITES = {"pedido": 100, "csrf": 100, "email": 254, "senha": 256, "codigo": 64}

MSG_ERRO = "E-mail, senha ou código incorreto."
MSG_BLOQUEIO = "Tentativas demais. Espere {minutos} minuto(s) e comece de novo pelo aplicativo."
MSG_INDISPONIVEL = "Não foi possível conferir o login agora. Tente de novo em instantes."

MAX_CONFERENCIAS_SIMULTANEAS = 4

_PAPEIS = {"dono": "Dono", "operacao": "Operação", "gestor": "Gestor", "leitor": "Leitor"}

_ESTATICOS = {
    CAMINHO_CSS: (CSS, "text/css; charset=utf-8"),
    CAMINHO_JS: (JS, "text/javascript; charset=utf-8"),
}


def _cabecalhos() -> dict[str, str]:
    return {
        "Cache-Control": "no-store",
        "Pragma": "no-cache",
        "Referrer-Policy": "no-referrer",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": (
            "default-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
        ),
    }


def _pagina(
    texto: str,
    status: int = 200,
    cookie: tuple[str, str] | None = None,
    secure: bool = False,
) -> HTMLResponse:
    resposta = HTMLResponse(texto, status_code=status, headers=_cabecalhos())
    if cookie is not None:
        resposta.set_cookie(
            cookie[0],
            cookie[1],
            max_age=TTL_PEDIDO,
            path=CAMINHO_LOGIN,
            secure=secure,
            httponly=True,
            samesite="strict",
        )
    return resposta


def pagina_erro(mensagem: str, status: int) -> HTMLResponse:
    return _pagina(html_erro(mensagem), status)


async def estatico(request: Request) -> Response:
    """Serve o CSS e o JS das telas (só os dois endereços conhecidos)."""
    achado = _ESTATICOS.get(request.url.path)
    if achado is None:
        return Response(status_code=404)
    conteudo, tipo = achado
    return Response(
        conteudo,
        media_type=tipo,
        headers={"Cache-Control": "no-cache", "X-Content-Type-Options": "nosniff"},
    )


def _nome_cookie(pedido: str) -> str:
    return "mcp_csrf_" + hash_valor(pedido)[:16]


def _papel_amigavel(papel: str) -> str:
    return _PAPEIS.get(papel, papel.replace("_", " ").capitalize())


class PaginasLogin:
    def __init__(
        self,
        armazem: ArmazemOAuth,
        cadastro: CadastroUsuarios,
        issuer: str,
        bloqueio: Bloqueio,
        sistema: ConfigSistema,
    ) -> None:
        self._armazem = armazem
        self._cadastro = cadastro
        self._sistema = sistema
        self._seguro = issuer.startswith("https://")
        self._bloqueio = bloqueio
        self._conferencias = anyio.CapacityLimiter(MAX_CONFERENCIAS_SIMULTANEAS)

    async def _dados_da_tela(self, pedido: str, client_id: str, dados: dict[str, Any]) -> Any:
        """CSRF novo, nome do aplicativo e site de retorno. None se o pedido já não vale."""
        csrf = await anyio.to_thread.run_sync(self._armazem.preparar_csrf, pedido)
        achado = await anyio.to_thread.run_sync(self._armazem.obter_cliente, client_id)
        if csrf is None or achado is None:
            return None
        nome = str(achado[0].get("client_name") or "Aplicativo sem nome")
        return csrf, nome, urlparse(str(dados["redirect_uri"])).netloc

    async def _mostrar(
        self,
        pedido: str,
        client_id: str,
        dados: dict[str, Any],
        *,
        email: str = "",
        erro: str | None = None,
        restantes: int | None = None,
        status: int = 200,
    ) -> Response:
        tela = await self._dados_da_tela(pedido, client_id, dados)
        if tela is None:
            return pagina_erro("Este pedido de login venceu ou já foi usado.", 400)
        csrf, nome, destino = tela
        corpo = html_login(
            caminho=CAMINHO_LOGIN,
            pedido=pedido,
            csrf=csrf,
            nome_app=nome,
            destino=destino,
            email=email,
            erro=erro,
            restantes=restantes,
        )
        return _pagina(corpo, status, cookie=(_nome_cookie(pedido), csrf), secure=self._seguro)

    async def _mostrar_confirmacao(
        self, pedido: str, client_id: str, dados: dict[str, Any], usuario_id: int
    ) -> Response:
        tela = await self._dados_da_tela(pedido, client_id, dados)
        pessoa = await anyio.to_thread.run_sync(self._cadastro.obter, usuario_id)
        if tela is None or pessoa is None:
            return pagina_erro("Este pedido de login venceu ou já foi usado.", 400)
        csrf, nome, destino = tela
        areas = [
            self._sistema.rotulo(v) for v in sorted(self._sistema.views_do_papel(pessoa.papel))
        ]
        corpo = html_confirmar(
            caminho=CAMINHO_LOGIN,
            pedido=pedido,
            csrf=csrf,
            nome_app=nome,
            destino=destino,
            nome_pessoa=pessoa.nome,
            papel=_papel_amigavel(pessoa.papel),
            areas=areas,
        )
        return _pagina(corpo, cookie=(_nome_cookie(pedido), csrf), secure=self._seguro)

    async def entrar_get(self, request: Request) -> Response:
        pedido = request.query_params.get("pedido", "")
        if not pedido or len(pedido) > _LIMITES["pedido"]:
            return pagina_erro("O endereço está incompleto.", 400)
        achado = await anyio.to_thread.run_sync(self._armazem.obter_pedido, pedido)
        if achado is None:
            return pagina_erro("Este pedido de login venceu ou já foi usado.", 400)
        return await self._mostrar(pedido, achado.client_id, achado.dados)

    async def entrar_post(self, request: Request) -> Response:
        form = await request.form()
        campos: dict[str, str] = {}
        for nome, limite in _LIMITES.items():
            valor = form.get(nome, "")
            if not isinstance(valor, str) or len(valor) > limite:
                return pagina_erro("Pedido inválido.", 400)
            campos[nome] = valor
        acao = form.get("acao", "")
        pedido, csrf = campos["pedido"], campos["csrf"]
        cookie = request.cookies.get(_nome_cookie(pedido), "")
        csrf_ok = (
            bool(csrf)
            and bool(cookie)
            and secrets.compare_digest(cookie.encode("utf-8"), csrf.encode("utf-8"))
        )
        if not csrf_ok or not await anyio.to_thread.run_sync(
            self._armazem.csrf_confere, pedido, csrf
        ):
            return pagina_erro("A página expirou ou não veio do conector. Abra de novo.", 403)

        if acao == "negar":
            dados = await anyio.to_thread.run_sync(self._armazem.negar_pedido, pedido)
            if dados is None:
                return pagina_erro("Este pedido de login venceu ou já foi usado.", 400)
            return self._voltar_recusado(dados)
        if acao == "autorizar":
            return await self._autorizar(pedido)
        if acao != "entrar":
            return pagina_erro("Pedido inválido.", 400)

        achado = await anyio.to_thread.run_sync(self._armazem.obter_pedido, pedido)
        if achado is None:
            return pagina_erro(
                "Este pedido de login venceu, já foi usado ou teve tentativas demais.", 400
            )

        email = campos["email"]
        quem = request.client.host if request.client else "?"
        try:
            situacao = await anyio.to_thread.run_sync(
                self._bloqueio.verificar, email, quem, "oauth"
            )
        except psycopg.Error as erro:
            _logger.error("login recusado: bloqueio sem banco (%s)", type(erro).__name__)
            return pagina_erro(MSG_INDISPONIVEL, 503)
        if situacao.bloqueado:
            _logger.warning("login bloqueado por tentativas demais")
            resposta = pagina_erro(
                MSG_BLOQUEIO.format(minutos=minutos_para_mensagem(situacao.espere_segundos)), 429
            )
            resposta.headers["Retry-After"] = str(situacao.espere_segundos)
            return resposta

        if not await anyio.to_thread.run_sync(self._armazem.gastar_tentativa, pedido):
            return pagina_erro("Tentativas demais neste pedido.", 429)

        try:
            usuario_id, conhecido, fator = await anyio.to_thread.run_sync(
                self._conferir,
                email,
                campos["senha"],
                campos["codigo"],
                limiter=self._conferencias,
            )
            if usuario_id is not None:
                await anyio.to_thread.run_sync(
                    self._bloqueio.registrar_entrada, email, quem, "oauth", usuario_id
                )
                guardado = await anyio.to_thread.run_sync(
                    self._armazem.autenticar_pedido, pedido, usuario_id
                )
                if not guardado:
                    return pagina_erro("Este pedido de login venceu ou já foi usado.", 400)
                _logger.info("senha e código conferidos para a pessoa %s", usuario_id)
                return await self._mostrar_confirmacao(
                    pedido, achado.client_id, achado.dados, usuario_id
                )
        except TotpError:
            _logger.error("login recusado: chave do 2FA ausente ou inválida")
            return pagina_erro("O servidor não está configurado para o login. Avise o dono.", 500)
        except psycopg.Error as erro:
            _logger.error("login recusado: erro de banco (%s)", type(erro).__name__)
            return pagina_erro(MSG_INDISPONIVEL, 503)

        _logger.warning("login recusado")
        try:
            await anyio.to_thread.run_sync(
                self._bloqueio.registrar_falha, email, quem, "oauth", fator, conhecido
            )
        except psycopg.Error as erro:
            _logger.error("falha de login não registrada (%s)", type(erro).__name__)
        restantes = max(MAX_TENTATIVAS_LOGIN - (achado.tentativas + 1), 0)
        if restantes == 0:
            return pagina_erro("Tentativas demais neste pedido.", 429)
        return await self._mostrar(
            pedido,
            achado.client_id,
            achado.dados,
            email=email,
            erro=MSG_ERRO,
            restantes=restantes,
            status=401,
        )

    async def _autorizar(self, pedido: str) -> Response:
        """Passo 2: a pessoa já entrou neste pedido e confirmou. Cria o código e volta."""
        if await anyio.to_thread.run_sync(self._armazem.pedido_autenticado, pedido) is None:
            return pagina_erro("Primeiro entre com a sua senha e o código do celular.", 400)
        concluido = await anyio.to_thread.run_sync(self._armazem.autorizar_pedido, pedido)
        if concluido is None:
            return pagina_erro("Este pedido de login venceu ou já foi usado.", 400)
        codigo, dados, usuario_id, client_id = concluido
        pessoa = await anyio.to_thread.run_sync(self._cadastro.obter, usuario_id)
        achado = await anyio.to_thread.run_sync(self._armazem.obter_cliente, client_id)
        _logger.info("conexão autorizada pela pessoa %s", usuario_id)
        nome = "Aplicativo sem nome"
        if achado is not None:
            nome = str(achado[0].get("client_name") or nome)
        papel = _papel_amigavel(pessoa.papel) if pessoa else ""
        destino = _endereco_de_volta(dados, code=codigo)
        if destino is None:
            return pagina_erro("O endereço de retorno do aplicativo não é válido.", 400)
        return _pagina(html_conectado(nome_app=nome, papel=papel, destino=destino))

    def _voltar_recusado(self, dados: dict[str, Any]) -> Response:
        destino = _endereco_de_volta(
            dados, error="access_denied", error_description="Acesso negado."
        )
        if destino is None:
            return pagina_erro("O endereço de retorno do aplicativo não é válido.", 400)
        return _pagina(html_recusado(destino=destino))

    def _conferir(
        self, email: str, senha: str, codigo: str
    ) -> tuple[int | None, int | None, Fator]:
        """Senha primeiro; o código só é olhado se a senha estiver certa.

        Devolve (pessoa que entrou, pessoa cadastrada que errou, o que errou).
        """
        usuario = self._cadastro.verificar_senha(email, senha)
        if usuario is None:
            return None, None, "senha"
        if not self._cadastro.verificar_segundo_fator(usuario.id, codigo):
            return None, usuario.id, "segundo_fator"
        return usuario.id, usuario.id, "segundo_fator"


def _endereco_de_volta(dados: dict[str, Any], **extra: str) -> str | None:
    """Endereço do aplicativo com code/state (ou erro). Só http(s): o resto não é seguido."""
    destino = construct_redirect_uri(str(dados["redirect_uri"]), state=str(dados["state"]), **extra)
    return destino if destino.startswith(("https://", "http://")) else None
