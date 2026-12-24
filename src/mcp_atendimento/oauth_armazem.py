"""Armazenamento do login OAuth no banco (schema mcp_auth, role atend_auth).

Regras:
- Identificador de pedido, CSRF, código de autorização e tokens são aleatórios (256 bits) e só o
  hash SHA-256 vai para o banco. Segredo de aplicativo também.
- Código de autorização e token de renovação valem uma vez: o `update ... where usado_em is null`
  garante isso mesmo com dois pedidos ao mesmo tempo.
- Todos os tokens de um login formam uma "família". Reuso de código ou de token de renovação já
  usado revoga a família inteira.
- O relógio é injetado, para os testes controlarem o tempo. Nada daqui é impresso em log.
"""

from __future__ import annotations

import hashlib
import secrets
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any, cast

import psycopg
from psycopg.types.json import Jsonb

from mcp_atendimento.config import Config, ConfigError

TTL_PEDIDO = 600
TTL_CODIGO = 60
TTL_ACESSO = 3600
TTL_REFRESH = 30 * 24 * 3600
MAX_TENTATIVAS_LOGIN = 5
MAX_CLIENTES = 1000
MAX_PEDIDOS_POR_CLIENTE = 20
MAX_PEDIDOS_PENDENTES = 500

Conexao = psycopg.Connection[tuple[object, ...]]


def hash_valor(valor: str) -> str:
    return hashlib.sha256(valor.encode("utf-8")).hexdigest()


def novo_valor() -> str:
    return secrets.token_urlsafe(32)


class LimiteError(Exception):
    """Passou do limite de aplicativos registrados ou de pedidos pendentes."""


@dataclass(frozen=True)
class Pedido:
    client_id: str
    dados: dict[str, Any]
    tentativas: int


@dataclass(frozen=True)
class CodigoGuardado:
    client_id: str
    usuario_id: int
    familia: str
    escopos: list[str]
    code_challenge: str
    redirect_uri: str
    resource: str
    expira_em: float
    usado: bool


@dataclass(frozen=True)
class TokenGuardado:
    client_id: str
    usuario_id: int
    familia: str
    escopos: list[str]
    resource: str
    expira_em: float
    email: str
    papel: str
    sistema: str


@dataclass(frozen=True)
class AplicativoConectado:
    """Um aplicativo (por exemplo, o Claude) com login válido, e quem o conectou."""

    client_id: str
    nome: str
    pessoas: tuple[str, ...]
    emails: tuple[str, ...]
    desde: datetime


@dataclass(frozen=True, repr=False)
class TokensEmitidos:
    acesso: str
    refresh: str
    expira_em_segundos: int
    escopos: list[str]

    def __repr__(self) -> str:
        return "TokensEmitidos(<tokens escondidos>)"


class ArmazemOAuth:
    def __init__(self, config: Config, relogio: Callable[[], float] = time.time) -> None:
        if not config.auth_senha:
            raise ConfigError("Falta a variável de ambiente MCP_AUTH_SENHA.")
        self._config = config
        self._relogio = relogio
        self._host = "localhost" if config.pg_host.startswith("/") else config.pg_host

    def _conectar(self) -> Conexao:
        return psycopg.connect(
            host=self._host,
            port=self._config.pg_port,
            dbname=self._config.pg_database,
            user=self._config.auth_usuario,
            password=self._config.auth_senha,
            connect_timeout=5,
            application_name="mcp-atendimento-oauth",
        )

    # --- aplicativos registrados ---

    def registrar_cliente(self, client_id: str, dados: dict[str, Any], segredo: str | None) -> None:
        segredo_hash = None if segredo is None else hash_valor(segredo)
        with self._conectar() as conn:
            total = conn.execute("select count(*) from mcp_auth.oauth_clientes").fetchone()
            if total is not None and int(cast(int, total[0])) >= MAX_CLIENTES:
                raise LimiteError("Há aplicativos registrados demais.")
            conn.execute(
                "insert into mcp_auth.oauth_clientes (client_id, segredo_hash, dados) "
                "values (%s, %s, %s)",
                (client_id, segredo_hash, Jsonb(dados)),
            )

    def obter_cliente(self, client_id: str) -> tuple[dict[str, Any], str | None] | None:
        with self._conectar() as conn:
            linha = conn.execute(
                "select dados, segredo_hash from mcp_auth.oauth_clientes where client_id = %s",
                (client_id,),
            ).fetchone()
        if linha is None:
            return None
        segredo_hash = None if linha[1] is None else str(linha[1])
        return cast(dict[str, Any], linha[0]), segredo_hash

    # --- pedidos de login (entre /authorize e a tela de senha) ---

    def criar_pedido(self, client_id: str, dados: dict[str, Any]) -> str:
        pedido = novo_valor()
        agora = self._relogio()
        with self._conectar() as conn:
            pendentes = conn.execute(
                "select count(*), count(*) filter (where client_id = %s) "
                "from mcp_auth.oauth_pedidos "
                "where usado_em is null and expira_em > to_timestamp(%s)",
                (client_id, agora),
            ).fetchone()
            if pendentes is not None and (
                int(cast(int, pendentes[0])) >= MAX_PEDIDOS_PENDENTES
                or int(cast(int, pendentes[1])) >= MAX_PEDIDOS_POR_CLIENTE
            ):
                raise LimiteError("Há pedidos de login pendentes demais.")
            conn.execute(
                "insert into mcp_auth.oauth_pedidos (pedido_hash, client_id, dados, expira_em) "
                "values (%s, %s, %s, to_timestamp(%s))",
                (hash_valor(pedido), client_id, Jsonb(dados), agora + TTL_PEDIDO),
            )
        return pedido

    def obter_pedido(self, pedido: str) -> Pedido | None:
        """Devolve o pedido se ainda vale: não usado, não vencido e com tentativas sobrando."""
        with self._conectar() as conn:
            linha = conn.execute(
                "select client_id, dados, tentativas from mcp_auth.oauth_pedidos "
                "where pedido_hash = %s and usado_em is null and expira_em > to_timestamp(%s) "
                "and tentativas < %s",
                (hash_valor(pedido), self._relogio(), MAX_TENTATIVAS_LOGIN),
            ).fetchone()
        if linha is None:
            return None
        return Pedido(str(linha[0]), cast(dict[str, Any], linha[1]), int(cast(int, linha[2])))

    def preparar_csrf(self, pedido: str) -> str | None:
        """Sorteia um token CSRF novo para o pedido (o anterior deixa de valer)."""
        token = novo_valor()
        with self._conectar() as conn:
            achou = conn.execute(
                "update mcp_auth.oauth_pedidos set csrf_hash = %s "
                "where pedido_hash = %s and usado_em is null and expira_em > to_timestamp(%s) "
                "returning 1",
                (hash_valor(token), hash_valor(pedido), self._relogio()),
            ).fetchone()
        return None if achou is None else token

    def csrf_confere(self, pedido: str, token: str) -> bool:
        with self._conectar() as conn:
            linha = conn.execute(
                "select csrf_hash from mcp_auth.oauth_pedidos where pedido_hash = %s",
                (hash_valor(pedido),),
            ).fetchone()
        if linha is None or linha[0] is None:
            return False
        return secrets.compare_digest(str(linha[0]), hash_valor(token))

    def gastar_tentativa(self, pedido: str) -> bool:
        """Conta uma tentativa de login. False se o pedido venceu ou passou do limite."""
        with self._conectar() as conn:
            achou = conn.execute(
                "update mcp_auth.oauth_pedidos set tentativas = tentativas + 1 "
                "where pedido_hash = %s and usado_em is null and expira_em > to_timestamp(%s) "
                "and tentativas < %s returning 1",
                (hash_valor(pedido), self._relogio(), MAX_TENTATIVAS_LOGIN),
            ).fetchone()
        return achou is not None

    def autenticar_pedido(self, pedido: str, usuario_id: int) -> bool:
        """Senha e código conferem: guarda quem entrou. O pedido ainda não vira código."""
        agora = self._relogio()
        with self._conectar() as conn:
            achou = conn.execute(
                "update mcp_auth.oauth_pedidos set usuario_id = %s, autenticado_em = "
                "to_timestamp(%s) where pedido_hash = %s and usado_em is null "
                "and expira_em > to_timestamp(%s) returning 1",
                (usuario_id, agora, hash_valor(pedido), agora),
            ).fetchone()
        return achou is not None

    def pedido_autenticado(self, pedido: str) -> tuple[Pedido, int] | None:
        """O pedido e a pessoa que entrou nele, se ainda vale (não usado, não vencido)."""
        with self._conectar() as conn:
            linha = conn.execute(
                "select client_id, dados, tentativas, usuario_id from mcp_auth.oauth_pedidos "
                "where pedido_hash = %s and usado_em is null and expira_em > to_timestamp(%s) "
                "and usuario_id is not null",
                (hash_valor(pedido), self._relogio()),
            ).fetchone()
        if linha is None:
            return None
        achado = Pedido(str(linha[0]), cast(dict[str, Any], linha[1]), int(cast(int, linha[2])))
        return achado, int(cast(int, linha[3]))

    def autorizar_pedido(self, pedido: str) -> tuple[str, dict[str, Any], int, str] | None:
        """A pessoa confirmou: gasta o pedido (uma vez só) e cria o código de autorização.

        Só vale para pedido que já passou por senha e código. None se já não vale."""
        agora = self._relogio()
        codigo = novo_valor()
        with self._conectar() as conn:
            linha = conn.execute(
                "update mcp_auth.oauth_pedidos set usado_em = to_timestamp(%s) "
                "where pedido_hash = %s and usado_em is null and expira_em > to_timestamp(%s) "
                "and usuario_id is not null returning client_id, dados, usuario_id",
                (agora, hash_valor(pedido), agora),
            ).fetchone()
            if linha is None:
                return None
            client_id = str(linha[0])
            dados = cast(dict[str, Any], linha[1])
            usuario_id = int(cast(int, linha[2]))
            if not self._usuario_pode_entrar(conn, usuario_id):
                return None
            conn.execute(
                "insert into mcp_auth.oauth_codigos (codigo_hash, client_id, usuario_id, familia, "
                "escopos, code_challenge, redirect_uri, resource, expira_em) "
                "values (%s, %s, %s, %s, %s, %s, %s, %s, to_timestamp(%s))",
                (
                    hash_valor(codigo),
                    client_id,
                    usuario_id,
                    uuid.uuid4(),
                    list(dados["escopos"]),
                    dados["code_challenge"],
                    dados["redirect_uri"],
                    dados["resource"],
                    agora + TTL_CODIGO,
                ),
            )
        return codigo, dados, usuario_id, client_id

    def negar_pedido(self, pedido: str) -> dict[str, Any] | None:
        """A pessoa clicou em "Negar": gasta o pedido sem criar código."""
        agora = self._relogio()
        with self._conectar() as conn:
            linha = conn.execute(
                "update mcp_auth.oauth_pedidos set usado_em = to_timestamp(%s) "
                "where pedido_hash = %s and usado_em is null and expira_em > to_timestamp(%s) "
                "returning dados",
                (agora, hash_valor(pedido), agora),
            ).fetchone()
        return None if linha is None else cast(dict[str, Any], linha[0])

    # --- código de autorização → tokens ---

    def carregar_codigo(self, client_id: str, codigo: str) -> CodigoGuardado | None:
        """Lê o código. Se ele já foi usado, é reuso: revoga tudo que ele gerou."""
        with self._conectar() as conn:
            linha = conn.execute(
                "select usuario_id, familia, escopos, code_challenge, redirect_uri, resource, "
                "extract(epoch from expira_em), usado_em is not null "
                "from mcp_auth.oauth_codigos where codigo_hash = %s and client_id = %s",
                (hash_valor(codigo), client_id),
            ).fetchone()
            if linha is None:
                return None
            guardado = CodigoGuardado(
                client_id,
                int(cast(int, linha[0])),
                str(linha[1]),
                list(cast(list[str], linha[2])),
                str(linha[3]),
                str(linha[4]),
                str(linha[5]),
                float(cast(float, linha[6])),
                bool(linha[7]),
            )
            if guardado.usado:
                self._revogar_familia(conn, guardado.familia)
                self._alerta_reuso(conn, "reuso_codigo")
                return None
        return guardado

    def trocar_codigo(self, client_id: str, codigo: str) -> TokensEmitidos | None:
        """Gasta o código (uma vez só) e emite os tokens. None se não puder."""
        agora = self._relogio()
        with self._conectar() as conn:
            linha = conn.execute(
                "update mcp_auth.oauth_codigos set usado_em = to_timestamp(%s) "
                "where codigo_hash = %s and client_id = %s and usado_em is null "
                "and expira_em > to_timestamp(%s) "
                "returning familia, usuario_id, escopos, resource",
                (agora, hash_valor(codigo), client_id, agora),
            ).fetchone()
            if linha is None:
                # Perdeu a corrida ou o código nunca valeu: se já foi usado, revoga a família.
                usado = conn.execute(
                    "select familia from mcp_auth.oauth_codigos "
                    "where codigo_hash = %s and client_id = %s and usado_em is not null",
                    (hash_valor(codigo), client_id),
                ).fetchone()
                if usado is not None:
                    self._revogar_familia(conn, str(usado[0]))
                    self._alerta_reuso(conn, "reuso_codigo")
                return None
            familia, usuario_id = str(linha[0]), int(cast(int, linha[1]))
            if not self._usuario_pode_entrar(conn, usuario_id):
                return None
            return self._emitir(
                conn,
                familia,
                client_id,
                usuario_id,
                list(cast(list[str], linha[2])),
                str(linha[3]),
            )

    # --- tokens ---

    def carregar_acesso(self, token: str) -> TokenGuardado | None:
        with self._conectar() as conn:
            linha = conn.execute(
                "select t.client_id, t.usuario_id, t.familia, t.escopos, t.resource, "
                "extract(epoch from t.expira_em), u.email, u.papel, u.sistema "
                "from mcp_auth.oauth_tokens t join mcp_auth.usuarios u on u.id = t.usuario_id "
                "where t.token_hash = %s and t.tipo = 'acesso' and t.revogado_em is null "
                "and t.expira_em > to_timestamp(%s) and u.ativo and u.totp_ativo",
                (hash_valor(token), self._relogio()),
            ).fetchone()
        if linha is None:
            return None
        return TokenGuardado(
            str(linha[0]),
            int(cast(int, linha[1])),
            str(linha[2]),
            list(cast(list[str], linha[3])),
            str(linha[4]),
            float(cast(float, linha[5])),
            str(linha[6]),
            str(linha[7]),
            str(linha[8]),
        )

    def carregar_refresh(self, client_id: str, token: str) -> TokenGuardado | None:
        """Lê o token de renovação. Se ele já foi usado ou revogado, é reuso: revoga a família."""
        with self._conectar() as conn:
            linha = conn.execute(
                "select t.usuario_id, t.familia, t.escopos, t.resource, "
                "extract(epoch from t.expira_em), t.usado_em is not null or "
                "t.revogado_em is not null, u.email, u.papel, u.sistema, u.ativo and u.totp_ativo "
                "from mcp_auth.oauth_tokens t join mcp_auth.usuarios u on u.id = t.usuario_id "
                "where t.token_hash = %s and t.tipo = 'refresh' and t.client_id = %s",
                (hash_valor(token), client_id),
            ).fetchone()
            if linha is None:
                return None
            familia = str(linha[1])
            if bool(linha[5]):
                self._revogar_familia(conn, familia)
                self._alerta_reuso(conn, "reuso_refresh")
                return None
            if not bool(linha[9]):
                return None
        return TokenGuardado(
            client_id,
            int(cast(int, linha[0])),
            familia,
            list(cast(list[str], linha[2])),
            str(linha[3]),
            float(cast(float, linha[4])),
            str(linha[6]),
            str(linha[7]),
            str(linha[8]),
        )

    def renovar(self, client_id: str, token: str, escopos: list[str]) -> TokensEmitidos | None:
        """Gasta o token de renovação (uma vez só) e emite um par novo na mesma família."""
        agora = self._relogio()
        with self._conectar() as conn:
            linha = conn.execute(
                "update mcp_auth.oauth_tokens set usado_em = to_timestamp(%s) "
                "where token_hash = %s and tipo = 'refresh' and client_id = %s "
                "and usado_em is null and revogado_em is null and expira_em > to_timestamp(%s) "
                "returning familia, usuario_id, resource",
                (agora, hash_valor(token), client_id, agora),
            ).fetchone()
            if linha is None:
                achou = conn.execute(
                    "select familia from mcp_auth.oauth_tokens "
                    "where token_hash = %s and tipo = 'refresh' and client_id = %s "
                    "and (usado_em is not null or revogado_em is not null)",
                    (hash_valor(token), client_id),
                ).fetchone()
                if achou is not None:
                    self._revogar_familia(conn, str(achou[0]))
                    self._alerta_reuso(conn, "reuso_refresh")
                return None
            familia, usuario_id = str(linha[0]), int(cast(int, linha[1]))
            if not self._usuario_pode_entrar(conn, usuario_id):
                self._revogar_familia(conn, familia)
                return None
            conn.execute(
                "update mcp_auth.oauth_tokens set revogado_em = to_timestamp(%s) "
                "where familia = %s and tipo = 'acesso' and revogado_em is null",
                (agora, familia),
            )
            return self._emitir(conn, familia, client_id, usuario_id, escopos, str(linha[2]))

    def revogar_familia_do_token(self, token: str) -> None:
        """Revoga o login inteiro (acesso e renovação) a que o token pertence."""
        with self._conectar() as conn:
            linha = conn.execute(
                "select familia from mcp_auth.oauth_tokens where token_hash = %s",
                (hash_valor(token),),
            ).fetchone()
            if linha is not None:
                self._revogar_familia(conn, str(linha[0]))

    def revogar_usuario(self, usuario_id: int) -> None:
        """Derruba todos os logins de uma pessoa (por exemplo, ao trocar o 2FA)."""
        with self._conectar() as conn:
            conn.execute(
                "update mcp_auth.oauth_tokens set revogado_em = to_timestamp(%s) "
                "where usuario_id = %s and revogado_em is null",
                (self._relogio(), usuario_id),
            )

    def aplicativos_conectados(self, sistema: str) -> list[AplicativoConectado]:
        """Aplicativos com login ainda válido (acesso não vencido ou renovação não usada)."""
        agora = self._relogio()
        with self._conectar() as conn:
            linhas = conn.execute(
                "select c.client_id, coalesce(c.dados->>'client_name', ''), u.nome, u.email, "
                "(select min(x.criado_em) from mcp_auth.oauth_tokens x "
                "where x.familia = t.familia) "
                "from mcp_auth.oauth_tokens t "
                "join mcp_auth.oauth_clientes c on c.client_id = t.client_id "
                "join mcp_auth.usuarios u on u.id = t.usuario_id "
                "where t.revogado_em is null and t.expira_em > to_timestamp(%s) "
                "and (t.tipo = 'acesso' or t.usado_em is null) "
                "and u.ativo and u.totp_ativo and u.sistema = %s "
                "group by c.client_id, c.dados->>'client_name', u.id, u.nome, u.email, t.familia "
                "order by 5 limit 200",
                (agora, sistema),
            ).fetchall()
        por_app: dict[str, dict[str, Any]] = {}
        for client_id, nome, pessoa, email, desde in linhas:
            app = por_app.setdefault(
                str(client_id),
                {"nome": str(nome) or "Aplicativo sem nome", "pessoas": {}, "desde": desde},
            )
            app["pessoas"][str(email)] = str(pessoa)
            app["desde"] = min(app["desde"], cast(datetime, desde))
        return [
            AplicativoConectado(
                client_id,
                dados["nome"],
                tuple(dados["pessoas"].values()),
                tuple(dados["pessoas"]),
                dados["desde"],
            )
            for client_id, dados in por_app.items()
        ]

    def revogar_aplicativo(self, client_id: str, sistema: str) -> int:
        """Derruba todos os logins (acesso e renovação) de um aplicativo. Devolve quantos."""
        with self._conectar() as conn:
            linhas = conn.execute(
                "update mcp_auth.oauth_tokens set revogado_em = to_timestamp(%s) "
                "where client_id = %s and revogado_em is null "
                "and usuario_id in (select id from mcp_auth.usuarios where sistema = %s) "
                "returning 1",
                (self._relogio(), client_id, sistema),
            ).fetchall()
            conn.execute(
                "update mcp_auth.oauth_codigos set usado_em = to_timestamp(%s) "
                "where client_id = %s and usado_em is null "
                "and usuario_id in (select id from mcp_auth.usuarios where sistema = %s)",
                (self._relogio(), client_id, sistema),
            )
        return len(linhas)

    # --- uso interno ---

    def _usuario_pode_entrar(self, conn: Conexao, usuario_id: int) -> bool:
        linha = conn.execute(
            "select 1 from mcp_auth.usuarios where id = %s and ativo and totp_ativo",
            (usuario_id,),
        ).fetchone()
        return linha is not None

    def _alerta_reuso(self, conn: Conexao, ataque: str) -> None:
        """Registra no log de segurança o reuso de um código ou token de renovação."""
        conn.execute(
            "insert into mcp_log.seguranca (quando, tipo, canal, ataque) "
            "values (to_timestamp(%s), 'ataque_barrado', 'oauth', %s)",
            (self._relogio(), ataque),
        )

    def _revogar_familia(self, conn: Conexao, familia: str) -> None:
        conn.execute(
            "update mcp_auth.oauth_tokens set revogado_em = to_timestamp(%s) "
            "where familia = %s and revogado_em is null",
            (self._relogio(), familia),
        )

    def _emitir(
        self,
        conn: Conexao,
        familia: str,
        client_id: str,
        usuario_id: int,
        escopos: list[str],
        resource: str,
    ) -> TokensEmitidos:
        agora = self._relogio()
        acesso, refresh = novo_valor(), novo_valor()
        for tipo, token, validade in (
            ("acesso", acesso, TTL_ACESSO),
            ("refresh", refresh, TTL_REFRESH),
        ):
            conn.execute(
                "insert into mcp_auth.oauth_tokens (familia, tipo, token_hash, client_id, "
                "usuario_id, escopos, resource, expira_em) "
                "values (%s, %s, %s, %s, %s, %s, %s, to_timestamp(%s))",
                (
                    familia,
                    tipo,
                    hash_valor(token),
                    client_id,
                    usuario_id,
                    escopos,
                    resource,
                    agora + validade,
                ),
            )
        return TokensEmitidos(acesso, refresh, TTL_ACESSO, escopos)
