"""O que o dono configura no painel: a ligação com o WhatsApp, o horário e as regras da empresa.

A credencial é cifrada (Fernet, chave MCP_CHAVE_LIGACAO, que mora fora do banco) antes de ser
guardada, e nunca volta para nenhuma tela, log ou mensagem de erro. Só a role `atend_config` entra
no schema mcp_config.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, time
from typing import cast

import psycopg
from cryptography.fernet import InvalidToken

from mcp_atendimento import ligacao as ligacoes
from mcp_atendimento.calculos import Atendimento
from mcp_atendimento.config import Config, ConfigError, chave_fernet, conferir_chaves
from mcp_atendimento.ligacao import Credencial, LigacaoError, TipoDeLigacao

MAX_CAMPO = 1000
MAX_REGRAS = 50
MAX_TITULO = 120
MAX_TEXTO = 2000

MIN_GUARDA, MAX_GUARDA = 1, 365


class CofreError(Exception):
    """Pedido recusado, com mensagem que a pessoa pode ler."""


class SemLigacaoError(CofreError):
    def __init__(self) -> None:
        super().__init__(
            "Nenhum WhatsApp está ligado ao conector. O dono precisa fazer a ligação no painel."
        )


def ligacoes_disponiveis(config: Config) -> dict[str, TipoDeLigacao]:
    """As ligações que o painel oferece. A fictícia só entra se o .env pedir."""
    tipos = [ligacoes.META, *([ligacoes.FICTICIA] if config.ligacao_ficticia else [])]
    return {t.codigo: t for t in tipos}


class CredencialIlegivelError(CofreError):
    """A chave do .env mudou: a credencial não abre mais e precisa ser refeita."""

    def __init__(self) -> None:
        super().__init__(
            "A credencial guardada não abre mais. O dono precisa ligar de novo no painel."
        )


@dataclass(frozen=True)
class Ligacao:
    """O que se pode mostrar da ligação. A credencial não está aqui de propósito."""

    tipo: str
    versao: int
    ligado_em: datetime
    numero_hash: str


@dataclass(frozen=True)
class LigacaoAberta:
    ligacao: Ligacao
    credencial: Credencial = field(repr=False)
    codigo_de_verificacao: str = field(repr=False)


@dataclass(frozen=True)
class Regra:
    id: int
    titulo: str
    texto: str
    atualizada_em: datetime


class Cofre:
    def __init__(self, config: Config) -> None:
        if not config.config_senha:
            raise ConfigError("Falta a variável de ambiente MCP_CONFIG_SENHA.")
        self._config = config
        conferir_chaves(config)
        self._fernet = chave_fernet(config.chave_ligacao, "MCP_CHAVE_LIGACAO")
        self.tipos = ligacoes_disponiveis(config)
        self.mudancas = 0  # quem guarda a ligação na memória percebe que ela mudou
        self._host = "localhost" if config.pg_host.startswith("/") else config.pg_host

    def _hmac(self, uso: str, valor: str) -> str:
        chave = self._config.chave_ligacao.strip().encode()
        texto = f"{uso}:{self._config.sistema}:{valor}".encode()
        return hmac.new(chave, texto, hashlib.sha256).hexdigest()

    def _conectar(self) -> psycopg.Connection[tuple[object, ...]]:
        return psycopg.connect(
            host=self._host,
            port=self._config.pg_port,
            dbname=self._config.pg_database,
            user=self._config.config_usuario,
            password=self._config.config_senha,
            connect_timeout=5,
            application_name="mcp-atendimento-config",
        )

    # --- ligação com o WhatsApp ---

    def _ler_ligacao(self) -> tuple[Ligacao, str] | None:
        with self._conectar() as conn:
            linha = conn.execute(
                "select tipo, versao, ligado_em, numero_hash, credencial_cifrada "
                "from mcp_config.ligacao where sistema = %s and credencial_cifrada is not null",
                (self._config.sistema,),
            ).fetchone()
        # Tipo que esta instalação não oferece (fictícia desligada no .env) vale como desligado.
        if linha is None or str(linha[0]) not in self.tipos:
            return None
        ligacao = Ligacao(
            str(linha[0]), cast(int, linha[1]), cast(datetime, linha[2]), str(linha[3])
        )
        return ligacao, str(linha[4])

    def ligacao(self) -> Ligacao | None:
        achada = self._ler_ligacao()
        return None if achada is None else achada[0]

    def ligar(self, codigo: str, campos: Credencial, quem: int) -> None:
        """Confere a credencial e só então guarda. Credencial recusada: nada muda."""
        tipo = self.tipos.get(codigo)
        if tipo is None:
            raise CofreError("Escolha uma ligação da lista.")
        limpos: dict[str, str] = {}
        for campo in tipo.campos:
            bruto = campos.get(campo.nome, "").strip()
            if not bruto or len(bruto) > MAX_CAMPO or not bruto.isprintable():
                raise CofreError(f"Preencha o campo '{campo.rotulo}'.")
            limpos[campo.nome] = bruto
        try:
            tipo.conferir(limpos)
        except LigacaoError as erro:
            raise CofreError(f"{erro} Nada foi salvo.") from None
        guardados = {f.nome: limpos[f.nome] for f in tipo.campos if f.guardar}
        cifrada = self._fernet.encrypt(json.dumps(guardados).encode()).decode("ascii")
        numero = self._hmac("numero", f"{codigo}:{limpos['numero_id']}")
        with self._conectar() as conn:
            conn.execute(
                "insert into mcp_config.ligacao "
                "(sistema, tipo, numero_hash, credencial_cifrada, ligado_por) "
                "values (%s, %s, %s, %s, %s) on conflict (sistema) do update set "
                "tipo = excluded.tipo, numero_hash = excluded.numero_hash, "
                "credencial_cifrada = excluded.credencial_cifrada, "
                "ligado_por = excluded.ligado_por, ligado_em = now(), "
                "versao = mcp_config.ligacao.versao + 1",
                (self._config.sistema, codigo, numero, cifrada, quem),
            )
        self.mudancas += 1

    def desligar(self) -> bool:
        """Apaga a credencial guardada. Devolve False se já não havia ligação."""
        with self._conectar() as conn:
            linha = conn.execute(
                "update mcp_config.ligacao set credencial_cifrada = null, versao = versao + 1 "
                "where sistema = %s and credencial_cifrada is not null returning versao",
                (self._config.sistema,),
            ).fetchone()
        self.mudancas += 1
        return linha is not None

    def abrir(self) -> LigacaoAberta:
        """A credencial decifrada só na memória, para conferir a assinatura dos avisos."""
        achada = self._ler_ligacao()
        if achada is None:
            raise SemLigacaoError
        ligacao, cifrada = achada
        try:
            credencial = json.loads(self._fernet.decrypt(cifrada.encode("ascii")))
        except (InvalidToken, ValueError):
            raise CredencialIlegivelError from None
        codigo = self._hmac("verificacao", ligacao.numero_hash)[:40]
        return LigacaoAberta(ligacao, credencial, codigo)

    # --- horário e prazo de guarda ---

    def atendimento(self) -> Atendimento:
        with self._conectar() as conn:
            linha = conn.execute(
                "select dias_de_guarda, dias, abre, fecha from mcp_config.atendimento "
                "where sistema = %s",
                (self._config.sistema,),
            ).fetchone()
        if linha is None:
            return Atendimento()
        return Atendimento(
            cast(int, linha[0]),
            tuple(cast(list[int], linha[1])),
            cast(time | None, linha[2]),
            cast(time | None, linha[3]),
        )

    def salvar_atendimento(
        self, guarda: str, dias: Sequence[int], abre: str, fecha: str, quem: int
    ) -> Atendimento:
        guarda = guarda.strip()
        if not (guarda.isascii() and guarda.isdigit() and len(guarda) <= 3) or not (
            MIN_GUARDA <= int(guarda) <= MAX_GUARDA
        ):
            raise CofreError(f"O prazo de guarda precisa ser de {MIN_GUARDA} a {MAX_GUARDA} dias.")
        dias = sorted(set(dias))
        horas: list[time | None] = [None, None]
        if dias or abre or fecha:
            try:
                horas = [time.fromisoformat(abre), time.fromisoformat(fecha)]
            except ValueError:
                raise CofreError("Preencha a hora em que abre e a hora em que fecha.") from None
            de, ate = cast(time, horas[0]), cast(time, horas[1])
            if not dias:
                raise CofreError("Marque os dias da semana em que a empresa atende.")
            if de.tzinfo or ate.tzinfo or de >= ate:
                raise CofreError("A hora de fechar precisa ser depois da hora de abrir.")
        novo = Atendimento(int(guarda), tuple(dias), *horas)
        with self._conectar() as conn:
            conn.execute(
                "insert into mcp_config.atendimento "
                "(sistema, dias_de_guarda, dias, abre, fecha, atualizado_por) "
                "values (%s, %s, %s, %s, %s, %s) on conflict (sistema) do update set "
                "dias_de_guarda = excluded.dias_de_guarda, dias = excluded.dias, "
                "abre = excluded.abre, fecha = excluded.fecha, "
                "atualizado_por = excluded.atualizado_por, atualizado_em = now()",
                (self._config.sistema, novo.dias_de_guarda, dias, novo.abre, novo.fecha, quem),
            )
        return novo

    # --- regras da empresa ---

    def regras(self) -> list[Regra]:
        with self._conectar() as conn:
            linhas = conn.execute(
                "select id, titulo, texto, atualizada_em from mcp_config.regras "
                "where sistema = %s and ativa order by lower(titulo), id",
                (self._config.sistema,),
            ).fetchall()
        return [
            Regra(cast(int, i), str(titulo), str(texto), cast(datetime, quando))
            for i, titulo, texto, quando in linhas
        ]

    def salvar_regra(self, ident: int | None, titulo: str, texto: str, quem: int) -> None:
        titulo = " ".join(titulo.split())
        texto = texto.replace("\r\n", "\n").strip()
        if not titulo or len(titulo) > MAX_TITULO or not titulo.isprintable():
            raise CofreError(f"Escreva um título de até {MAX_TITULO} letras.")
        if not texto or len(texto) > MAX_TEXTO or "\x00" in texto:
            raise CofreError(f"Escreva a regra com até {MAX_TEXTO} letras.")
        with self._conectar() as conn:
            if ident is not None:
                achada = conn.execute(
                    "update mcp_config.regras set titulo = %s, texto = %s, atualizada_por = %s, "
                    "atualizada_em = now() where id = %s and sistema = %s and ativa returning id",
                    (titulo, texto, quem, ident, self._config.sistema),
                ).fetchone()
                if achada is None:
                    raise CofreError("Essa regra não existe mais. Abra a lista de novo.")
                return
            conn.execute(
                "select pg_advisory_xact_lock(hashtextextended(%s, 1))", (self._config.sistema,)
            )
            total = conn.execute(
                "select count(*) from mcp_config.regras where sistema = %s and ativa",
                (self._config.sistema,),
            ).fetchone()
            if total is not None and cast(int, total[0]) >= MAX_REGRAS:
                raise CofreError(f"O limite é de {MAX_REGRAS} regras. Junte ou retire alguma.")
            conn.execute(
                "insert into mcp_config.regras (sistema, titulo, texto, atualizada_por) "
                "values (%s, %s, %s, %s)",
                (self._config.sistema, titulo, texto, quem),
            )

    def retirar_regra(self, ident: int, quem: int) -> None:
        """A regra deixa de valer. A linha fica no banco, para o histórico."""
        with self._conectar() as conn:
            achada = conn.execute(
                "update mcp_config.regras set ativa = false, atualizada_por = %s, "
                "atualizada_em = now() where id = %s and sistema = %s and ativa returning id",
                (quem, ident, self._config.sistema),
            ).fetchone()
        if achada is None:
            raise CofreError("Essa regra não existe mais. Abra a lista de novo.")
