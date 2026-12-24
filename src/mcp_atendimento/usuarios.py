"""Cadastro de quem pode usar o conector (schema mcp_auth).

Uso: `uv run python -m mcp_atendimento usuario criar|desativar|listar|totp|senha`.

Regras:
- Cada pessoa tem também o código do celular (2FA, TOTP) e 8 códigos de recuperação de uso único
  (ver `totp.py`). O segredo fica cifrado e os códigos de recuperação só como hash.
- A senha é lida sem eco no terminal e guardada só como hash argon2id. Nunca é impressa, nem
  entra em log ou em mensagem de erro.
- Só a role `atend_auth` mexe nesta tabela. Ela não tem DELETE: quem sai é desativado.
- Os papéis vêm da tabela (`dono` e `leitor`) e são conferidos aqui e no banco.
- Pelo painel, a pessoa nasce sem senha e recebe um link de uso único (30 minutos) para criar a
  própria senha e ligar o código do celular. O dono nunca fica sabendo a senha de ninguém. Do link
  só o hash fica guardado (tabela `mcp_auth.links`).
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import io
import re
import secrets
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Literal, TextIO, cast

import psycopg
import segno
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from mcp_atendimento.config import Config, ConfigError, ambiente, carregar
from mcp_atendimento.totp import (
    CifraSegredo,
    TotpError,
    endereco_otpauth,
    gerar_codigos_recuperacao,
    normalizar_codigo_recuperacao,
    novo_segredo,
    passo_aceito,
)

# Os três últimos são os papéis de `sistema.py`.
PAPEIS = ("dono", "leitor", "operacao", "gestor")
SENHA_MINIMA = 12
SENHA_MAXIMA = 128
CAMINHO_ACESSO = "/acesso"
# Pessoa criada pelo painel nasce sem senha: este valor não é um hash, então senha nenhuma confere.
SEM_SENHA = "!"
MINUTOS_DO_LINK = 30
MAX_ERROS_NO_LINK = 3
MINIMO_DO_PASSE = 32
PAPEL_DONO = "dono"

TipoDeLink = Literal["primeiro_acesso", "senha", "totp"]

_EMAIL = re.compile(r"^[^@\s<>()\[\]\\,;:\"]{1,64}@[a-z0-9]([a-z0-9.-]*[a-z0-9])?\.[a-z]{2,}$")
_SISTEMA = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
_CONTROLE = re.compile(r"[\x00-\x1f\x7f]")

Conexao = psycopg.Connection[tuple[object, ...]]


class UsuarioError(Exception):
    """Pedido inválido ou recusado, com mensagem que a pessoa pode ler."""


@dataclass(frozen=True)
class Usuario:
    id: int
    email: str
    nome: str
    papel: str
    sistema: str
    ativo: bool
    criado_em: datetime
    totp_ativo: bool = False


@dataclass(frozen=True, repr=False)
class PreparoTotp:
    """O que a pessoa precisa guardar do 2FA. Aparece uma vez só; nunca vai para log."""

    endereco_otpauth: str
    segredo: str
    codigos_recuperacao: tuple[str, ...]

    def __repr__(self) -> str:
        return "PreparoTotp(<segredo e códigos escondidos>)"


@dataclass(frozen=True)
class Link:
    """Um link ainda válido e a pessoa dele. O texto do link nunca fica aqui."""

    id: int
    usuario: Usuario
    tipo: TipoDeLink
    etapa: str


# Colunas lidas por `_usuario`, sempre nesta ordem.
_COLUNAS = "id, email, nome, papel, sistema, ativo, criado_em, totp_ativo"
_COLUNAS_U = ", ".join(f"u.{c}" for c in _COLUNAS.split(", "))


MSG_EMAIL_RECUSADO = (
    "Não foi possível cadastrar este e-mail. Se a pessoa já está na lista, use as ações dela."
)


def hash_do_link(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def normalizar_email(email: str) -> str:
    limpo = email.strip().lower()
    if len(limpo) > 254 or not _EMAIL.match(limpo):
        raise UsuarioError("E-mail inválido.")
    return limpo


def _validar_nome(nome: str) -> str:
    limpo = nome.strip()
    if not limpo or len(limpo) > 120 or _CONTROLE.search(limpo):
        raise UsuarioError("Nome inválido: use de 1 a 120 caracteres, sem caracteres de controle.")
    return limpo


def _validar_papel(papel: str) -> str:
    if papel not in PAPEIS:
        raise UsuarioError(f"Papel inválido. Use um destes: {', '.join(PAPEIS)}.")
    return papel


def _validar_sistema(sistema: str) -> str:
    limpo = sistema.strip()
    if not _SISTEMA.match(limpo):
        raise UsuarioError(
            "Sistema inválido: use letras minúsculas, números, '-' ou '_' (até 63 caracteres)."
        )
    return limpo


def _validar_senha(senha: str, email: str) -> None:
    if len(senha) < SENHA_MINIMA:
        raise UsuarioError(f"A senha precisa ter pelo menos {SENHA_MINIMA} caracteres.")
    if len(senha) > SENHA_MAXIMA:
        raise UsuarioError(f"A senha pode ter no máximo {SENHA_MAXIMA} caracteres.")
    if senha.lower() == email or senha.lower() == email.partition("@")[0]:
        raise UsuarioError("A senha não pode ser igual ao e-mail.")


def _sem_hifen(codigo: str) -> str:
    return codigo.replace("-", "")


def _derrubar_logins(conn: Conexao, usuario_id: int) -> None:
    """Revoga os tokens de login da pessoa (ao desativar ou ao trocar o 2FA)."""
    conn.execute(
        "update mcp_auth.oauth_tokens set revogado_em = now() "
        "where usuario_id = %s and revogado_em is null",
        (usuario_id,),
    )


def _usuario(linha: tuple[object, ...]) -> Usuario:
    """Monta a pessoa: id, email, nome, papel, sistema, ativo, criado_em, totp_ativo."""
    id_, email, nome, papel, sistema, ativo, criado_em, totp_ativo = linha
    return Usuario(
        int(cast(int, id_)),
        str(email),
        str(nome),
        str(papel),
        str(sistema),
        bool(ativo),
        cast(datetime, criado_em),
        bool(totp_ativo),
    )


class CadastroUsuarios:
    def __init__(self, config: Config, relogio: Callable[[], float] = time.time) -> None:
        if not config.auth_senha:
            raise ConfigError("Falta a variável de ambiente MCP_AUTH_SENHA.")
        self._config = config
        self._relogio = relogio
        self._hasher = PasswordHasher()  # argon2id
        # Hash de mentira, para gastar o mesmo tempo quando o e-mail não existe.
        self._hash_falso = self._hasher.hash("senha-falsa-so-para-igualar-o-tempo")
        # Nunca usa o socket do administrador: entra pela rede local, com senha.
        self._host = "localhost" if config.pg_host.startswith("/") else config.pg_host

    def _conectar(self) -> Conexao:
        return psycopg.connect(
            host=self._host,
            port=self._config.pg_port,
            dbname=self._config.pg_database,
            user=self._config.auth_usuario,
            password=self._config.auth_senha,
            connect_timeout=5,
            application_name="mcp-atendimento-auth",
        )

    def criar(self, email: str, nome: str, papel: str, sistema: str, senha: str) -> Usuario:
        email = normalizar_email(email)
        nome = _validar_nome(nome)
        papel = _validar_papel(papel)
        sistema = _validar_sistema(sistema)
        _validar_senha(senha, email)
        senha_hash = self._hasher.hash(senha)
        try:
            with self._conectar() as conn:
                linha = conn.execute(
                    "insert into mcp_auth.usuarios (email, nome, papel, sistema, senha_hash) "
                    "values (%s, %s, %s, %s, %s) "
                    "returning id, email, nome, papel, sistema, ativo, criado_em, totp_ativo",
                    (email, nome, papel, sistema, senha_hash),
                ).fetchone()
        except psycopg.errors.UniqueViolation as erro:
            raise UsuarioError("Já existe um usuário com este e-mail.") from erro
        if linha is None:
            raise UsuarioError("O banco não devolveu o usuário criado.")
        return _usuario(linha)

    def desativar(self, email: str) -> bool:
        """Desativa a pessoa. Devolve False se o e-mail não existe."""
        email = normalizar_email(email)
        with self._conectar() as conn:
            achou = conn.execute(
                "update mcp_auth.usuarios set ativo = false where email = %s returning id",
                (email,),
            ).fetchone()
            if achou is not None:
                _derrubar_logins(conn, int(cast(int, achou[0])))
                self._revogar_links(conn, int(cast(int, achou[0])))
        return achou is not None

    def listar(self) -> list[Usuario]:
        with self._conectar() as conn:
            linhas = conn.execute(
                "select id, email, nome, papel, sistema, ativo, criado_em, totp_ativo "
                "from mcp_auth.usuarios order by id"
            ).fetchall()
        return [_usuario(linha) for linha in linhas]

    def obter(self, usuario_id: int) -> Usuario | None:
        with self._conectar() as conn:
            linha = conn.execute(
                "select id, email, nome, papel, sistema, ativo, criado_em, totp_ativo "
                "from mcp_auth.usuarios where id = %s",
                (usuario_id,),
            ).fetchone()
        return None if linha is None else _usuario(linha)

    def marca_de_acesso(self, usuario_id: int) -> str:
        """Muda quando a senha ou o celular da pessoa muda. Não serve para descobrir nenhum dos
        dois: é um hash do que já está guardado cifrado."""
        with self._conectar() as conn:
            linha = conn.execute(
                "select senha_hash, totp_segredo_cifrado from mcp_auth.usuarios where id = %s",
                (usuario_id,),
            ).fetchone()
        return "" if linha is None else hashlib.sha256(repr(linha).encode()).hexdigest()

    def verificar_senha(self, email: str, senha: str) -> Usuario | None:
        """Devolve a pessoa se e-mail e senha batem e ela está ativa; senão, None."""
        try:
            email = normalizar_email(email)
        except UsuarioError:
            self._gastar_tempo(senha)
            return None
        if len(senha) > SENHA_MAXIMA:
            return None
        with self._conectar() as conn:
            linha = conn.execute(
                "select id, email, nome, papel, sistema, ativo, criado_em, totp_ativo, senha_hash "
                "from mcp_auth.usuarios where email = %s",
                (email,),
            ).fetchone()
            if linha is None:
                self._gastar_tempo(senha)
                return None
            senha_hash = str(linha[-1])
            if senha_hash == SEM_SENHA:
                self._gastar_tempo(senha)
                return None
            try:
                self._hasher.verify(senha_hash, senha)
            except (VerificationError, InvalidHashError):
                return None
            usuario = _usuario(linha[:-1])
            if not usuario.ativo:
                return None
            if self._hasher.check_needs_rehash(senha_hash):
                conn.execute(
                    "update mcp_auth.usuarios set senha_hash = %s where id = %s",
                    (self._hasher.hash(senha), usuario.id),
                )
            return usuario

    # --- pessoas pelo painel: sem senha no começo, links de uso único ---

    def criar_sem_senha(self, email: str, nome: str, papel: str, sistema: str) -> Usuario:
        """Cria a pessoa sem senha e sem 2FA. Ela só entra depois do link de primeiro acesso."""
        email = normalizar_email(email)
        nome = _validar_nome(nome)
        papel = _validar_papel(papel)
        sistema = _validar_sistema(sistema)
        try:
            with self._conectar() as conn:
                linha = conn.execute(
                    "insert into mcp_auth.usuarios (email, nome, papel, sistema, senha_hash) "  # noqa: S608
                    f"values (%s, %s, %s, %s, %s) returning {_COLUNAS}",
                    (email, nome, papel, sistema, SEM_SENHA),
                ).fetchone()
        except psycopg.errors.UniqueViolation as erro:
            # Sem dizer "já existe": o e-mail pode ser de outro sistema, que este dono não vê.
            raise UsuarioError(MSG_EMAIL_RECUSADO) from erro
        if linha is None:
            raise UsuarioError("O banco não devolveu o usuário criado.")
        return _usuario(linha)

    def listar_do_sistema(self, sistema: str) -> list[Usuario]:
        with self._conectar() as conn:
            linhas = conn.execute(
                f"select {_COLUNAS} from mcp_auth.usuarios where sistema = %s "  # noqa: S608
                "order by ativo desc, lower(nome), id",
                (sistema,),
            ).fetchall()
        return [_usuario(linha) for linha in linhas]

    def mudar_ativo(
        self, usuario_id: int, sistema: str, ativo: bool, quem: int | None = None
    ) -> Usuario:
        """Desativa ou reativa uma pessoa do sistema. Ninguém fica trancado para fora:
        não dá para desativar a si mesmo nem o último dono ativo."""
        with self._conectar() as conn:
            # Trava os donos do sistema: dois pedidos juntos não tiram os dois últimos donos.
            conn.execute(
                "select id from mcp_auth.usuarios where sistema = %s and papel = %s for update",
                (sistema, PAPEL_DONO),
            ).fetchall()
            linha = conn.execute(
                f"select {_COLUNAS} from mcp_auth.usuarios "  # noqa: S608
                "where id = %s and sistema = %s for update",
                (usuario_id, sistema),
            ).fetchone()
            if linha is None:
                raise UsuarioError("Pessoa não encontrada.")
            alvo = _usuario(linha)
            if not ativo:
                if quem is not None and alvo.id == quem:
                    raise UsuarioError("Você não pode desativar a si mesmo.")
                if alvo.papel == PAPEL_DONO and alvo.ativo:
                    outros = conn.execute(
                        "select count(*) from mcp_auth.usuarios where sistema = %s "
                        "and papel = %s and ativo and id <> %s",
                        (sistema, PAPEL_DONO, alvo.id),
                    ).fetchone()
                    if outros is None or int(cast(int, outros[0])) == 0:
                        raise UsuarioError(
                            "Esta pessoa é o último dono ativo. Cadastre outro dono antes."
                        )
            conn.execute("update mcp_auth.usuarios set ativo = %s where id = %s", (ativo, alvo.id))
            if not ativo:
                _derrubar_logins(conn, alvo.id)
                self._revogar_links(conn, alvo.id)
            nova = conn.execute(
                f"select {_COLUNAS} from mcp_auth.usuarios where id = %s",  # noqa: S608
                (alvo.id,),
            ).fetchone()
        if nova is None:
            raise UsuarioError("Pessoa não encontrada.")
        return _usuario(nova)

    def _revogar_links(self, conn: Conexao, usuario_id: int) -> None:
        conn.execute(
            "update mcp_auth.links set revogado_em = to_timestamp(%s) "
            "where usuario_id = %s and usado_em is null and revogado_em is null",
            (self._relogio(), usuario_id),
        )

    def criar_link(
        self,
        usuario_id: int,
        tipo: TipoDeLink,
        sistema: str,
        criado_por: int | None = None,
    ) -> tuple[str, TipoDeLink]:
        """Gera um link novo (os antigos da pessoa deixam de valer). Devolve o texto do link,
        que aparece uma vez só, e o tipo que valeu.

        Quem ainda não tem senha, ou pede senha nova sem ter o 2FA ligado, recebe o link de
        primeiro acesso (cria a senha e liga o 2FA)."""
        agora = self._relogio()
        token = secrets.token_urlsafe(32)
        with self._conectar() as conn:
            linha = conn.execute(
                "select ativo, totp_ativo, senha_hash <> %s from mcp_auth.usuarios "
                "where id = %s and sistema = %s for update",
                (SEM_SENHA, usuario_id, sistema),
            ).fetchone()
            if linha is None:
                raise UsuarioError("Pessoa não encontrada.")
            ativo, totp_ativo, tem_senha = bool(linha[0]), bool(linha[1]), bool(linha[2])
            if not ativo:
                raise UsuarioError("Esta pessoa está desativada. Reative antes de gerar o link.")
            if not tem_senha or (tipo == "senha" and not totp_ativo):
                tipo = "primeiro_acesso"
            self._revogar_links(conn, usuario_id)
            conn.execute(
                "insert into mcp_auth.links (usuario_id, tipo, token_hash, criado_por, criado_em, "
                "expira_em) values (%s, %s, %s, %s, to_timestamp(%s), to_timestamp(%s))",
                (
                    usuario_id,
                    tipo,
                    hash_do_link(token),
                    criado_por,
                    agora,
                    agora + MINUTOS_DO_LINK * 60,
                ),
            )
        return token, tipo

    def _link(
        self, conn: Conexao, token: str, passe: str = "", *, travar: bool = False
    ) -> Link | None:
        """O link, se vale. Na etapa do QR code, só para o navegador que passou pela etapa 1.

        `passe` é o segredo que só esse navegador tem (cookie); no banco fica o hash dele."""
        if not token or len(token) > 200 or len(passe) > 200:
            return None
        linha = conn.execute(
            f"select l.id, l.tipo, l.etapa, l.passe_hash, {_COLUNAS_U} from mcp_auth.links l "  # noqa: S608
            "join mcp_auth.usuarios u on u.id = l.usuario_id "
            "where l.token_hash = %s and l.usado_em is null and l.revogado_em is null "
            "and l.expira_em > to_timestamp(%s) and l.criado_em <= to_timestamp(%s) "
            "and l.tentativas < %s and u.ativo" + (" for update of l" if travar else ""),
            (hash_do_link(token), self._relogio(), self._relogio(), MAX_ERROS_NO_LINK),
        ).fetchone()
        if linha is None:
            return None
        if str(linha[2]) == "totp":
            guardado = "" if linha[3] is None else str(linha[3])
            if not passe or not secrets.compare_digest(hash_do_link(passe), guardado):
                return None
        return Link(
            int(cast(int, linha[0])),
            _usuario(linha[4:]),
            cast(TipoDeLink, str(linha[1])),
            str(linha[2]),
        )

    def abrir_link(self, token: str, passe: str = "") -> Link | None:
        """O link, se ainda vale (não usado, não vencido, sem erros demais, pessoa ativa)."""
        with self._conectar() as conn:
            return self._link(conn, token, passe)

    def _passar_de_etapa(self, conn: Conexao, link: Link, passe: str) -> None:
        if len(passe) < MINIMO_DO_PASSE:
            raise UsuarioError("Abra o link de novo e tente outra vez.")
        conn.execute(
            "update mcp_auth.links set etapa = 'totp', passe_hash = %s where id = %s",
            (hash_do_link(passe), link.id),
        )

    def _errou_no_link(self, conn: Conexao, link: Link) -> None:
        conn.execute(
            "update mcp_auth.links set tentativas = tentativas + 1 where id = %s", (link.id,)
        )

    def _gastar_link(self, conn: Conexao, link: Link) -> None:
        conn.execute(
            "update mcp_auth.links set usado_em = to_timestamp(%s) where id = %s",
            (self._relogio(), link.id),
        )

    def link_criar_senha(self, token: str, senha: str, passe: str) -> PreparoTotp | None:
        """Primeiro acesso, passo 1: a pessoa cria a senha. Devolve o 2FA para ela configurar.

        None se o link não vale (ou não é deste tipo). Senha fraca levanta UsuarioError."""
        self._cifra()  # falha antes de mexer em algo, se a chave do 2FA não serve
        with self._conectar() as conn:
            link = self._link(conn, token, travar=True)
            if link is None or link.tipo != "primeiro_acesso" or link.etapa != "inicio":
                return None
            _validar_senha(senha, link.usuario.email)
            conn.execute(
                "update mcp_auth.usuarios set senha_hash = %s where id = %s",
                (self._hasher.hash(senha), link.usuario.id),
            )
            self._passar_de_etapa(conn, link, passe)
            _derrubar_logins(conn, link.usuario.id)
            return self._preparar_totp_em(conn, link.usuario.email)

    def link_conferir_senha(self, token: str, senha: str, passe: str) -> PreparoTotp | None:
        """Novo 2FA, passo 1: a pessoa prova que é ela com a senha atual. Cada erro conta."""
        self._cifra()
        with self._conectar() as conn:
            link = self._link(conn, token, travar=True)
            if link is None or link.tipo != "totp" or link.etapa != "inicio":
                return None
            if not self._senha_confere(conn, link.usuario.id, senha):
                self._errou_no_link(conn, link)
                return None
            self._passar_de_etapa(conn, link, passe)
            return self._preparar_totp_em(conn, link.usuario.email)

    def link_refazer_totp(self, token: str, passe: str) -> PreparoTotp | None:
        """A pessoa reabriu a página do QR code: gera outro (o anterior deixa de valer).

        Só para o navegador que passou pela etapa 1, e com o link travado: não corre junto
        com a confirmação do código."""
        with self._conectar() as conn:
            link = self._link(conn, token, passe, travar=True)
            if link is None or link.etapa != "totp":
                return None
            return self._preparar_totp_em(conn, link.usuario.email)

    def link_confirmar_totp(self, token: str, codigo: str, passe: str) -> bool:
        """Passo final dos links com 2FA: o código do app bate e o link é gasto."""
        with self._conectar() as conn:
            link = self._link(conn, token, passe, travar=True)
            if link is None or link.etapa != "totp":
                return False
            # Mesma transação: o link só é gasto se o 2FA ligou.
            if not self._confirmar_totp_em(conn, link.usuario.email, codigo):
                self._errou_no_link(conn, link)
                return False
            self._gastar_link(conn, link)
        return True

    def link_trocar_senha(self, token: str, senha: str, codigo: str) -> bool:
        """Link de nova senha: vale com o código do celular (ou de recuperação) da pessoa."""
        with self._conectar() as conn:
            # Link travado antes de conferir o código: pedidos ao mesmo tempo entram em fila,
            # e o limite de erros do link vale de verdade.
            link = self._link(conn, token, travar=True)
            if link is None or link.tipo != "senha":
                return False
            _validar_senha(senha, link.usuario.email)
            if not self.verificar_segundo_fator(link.usuario.id, codigo):
                self._errou_no_link(conn, link)
                return False
            conn.execute(
                "update mcp_auth.usuarios set senha_hash = %s where id = %s",
                (self._hasher.hash(senha), link.usuario.id),
            )
            _derrubar_logins(conn, link.usuario.id)
            self._gastar_link(conn, link)
        return True

    def _senha_confere(self, conn: Conexao, usuario_id: int, senha: str) -> bool:
        linha = conn.execute(
            "select senha_hash from mcp_auth.usuarios where id = %s and ativo", (usuario_id,)
        ).fetchone()
        if linha is None or str(linha[0]) == SEM_SENHA or len(senha) > SENHA_MAXIMA:
            self._gastar_tempo(senha)
            return False
        try:
            self._hasher.verify(str(linha[0]), senha)
        except (VerificationError, InvalidHashError):
            return False
        return True

    def trocar_senha(self, usuario_id: int, nova: str) -> None:
        """Grava a senha nova de quem já provou quem é (senha atual + código) e derruba os
        acessos abertos. Senha fraca levanta UsuarioError e nada muda."""
        with self._conectar() as conn:
            linha = conn.execute(
                "select email from mcp_auth.usuarios where id = %s and ativo for update",
                (usuario_id,),
            ).fetchone()
            if linha is None:
                raise UsuarioError("Pessoa não encontrada.")
            _validar_senha(nova, str(linha[0]))
            conn.execute(
                "update mcp_auth.usuarios set senha_hash = %s where id = %s",
                (self._hasher.hash(nova), usuario_id),
            )
            _derrubar_logins(conn, usuario_id)
            self._revogar_links(conn, usuario_id)

    def validar_senha_nova(self, senha: str, email: str) -> None:
        """Levanta UsuarioError se a senha não serve (antes de gastar o código do celular)."""
        _validar_senha(senha, normalizar_email(email))

    # --- segundo fator: código do celular (TOTP) e códigos de recuperação ---

    def _cifra(self) -> CifraSegredo:
        """Falha com mensagem clara se a chave não existe ou não serve (nada é guardado)."""
        return CifraSegredo(self._config.chave_totp)

    def exigir_cifra(self) -> None:
        """Confere a chave do 2FA antes de qualquer cadastro. Levanta TotpError se não der."""
        self._cifra()

    def preparar_totp(self, email: str) -> PreparoTotp:
        """Gera segredo novo e 8 códigos de recuperação para a pessoa (e invalida os antigos).

        O segredo vai cifrado para o banco e o 2FA fica pendente até `confirmar_totp`.
        Quem chama mostra o resultado uma vez só.
        """
        with self._conectar() as conn:
            return self._preparar_totp_em(conn, normalizar_email(email))

    def _preparar_totp_em(self, conn: Conexao, email: str) -> PreparoTotp:
        cifra = self._cifra()
        segredo = novo_segredo()
        codigos = gerar_codigos_recuperacao()
        cifrado = cifra.cifrar(segredo)
        hashes = [self._hasher.hash(_sem_hifen(codigo)) for codigo in codigos]
        achou = conn.execute(
            "select id from mcp_auth.usuarios where email = %s for update", (email,)
        ).fetchone()
        if achou is None:
            raise UsuarioError("Não existe usuário com este e-mail.")
        usuario_id = int(cast(int, achou[0]))
        conn.execute(
            "update mcp_auth.usuarios set totp_segredo_cifrado = %s, totp_ativo = false, "
            "totp_ultimo_passo = null where id = %s",
            (cifrado, usuario_id),
        )
        _derrubar_logins(conn, usuario_id)
        conn.execute(
            "update mcp_auth.codigos_recuperacao set revogado_em = now() "
            "where usuario_id = %s and usado_em is null and revogado_em is null",
            (usuario_id,),
        )
        with conn.cursor() as cursor:
            cursor.executemany(
                "insert into mcp_auth.codigos_recuperacao (usuario_id, codigo_hash) "
                "values (%s, %s)",
                [(usuario_id, h) for h in hashes],
            )
        return PreparoTotp(endereco_otpauth(segredo, email), segredo, tuple(codigos))

    def confirmar_totp(self, email: str, codigo: str) -> bool:
        """Liga o 2FA se o código do app bate com o segredo pendente. Devolve se ligou."""
        try:
            email = normalizar_email(email)
        except UsuarioError:
            return False
        with self._conectar() as conn:
            return self._confirmar_totp_em(conn, email, codigo)

    def _confirmar_totp_em(self, conn: Conexao, email: str, codigo: str) -> bool:
        cifra = self._cifra()
        linha = conn.execute(
            "select id, totp_segredo_cifrado from mcp_auth.usuarios "
            "where email = %s and totp_ativo = false and totp_segredo_cifrado is not null "
            "for update",
            (email,),
        ).fetchone()
        if linha is None:
            return False
        segredo = cifra.decifrar(str(linha[1]))
        passo = passo_aceito(segredo, codigo, self._relogio())
        if passo is None:
            return False
        conn.execute(
            "update mcp_auth.usuarios set totp_ativo = true, totp_ultimo_passo = %s where id = %s",
            (passo, linha[0]),
        )
        return True

    def verificar_totp(self, usuario_id: int, codigo: str) -> bool:
        """Confere o código do celular de uma pessoa ativa com 2FA ligado.

        Cada código vale uma vez: depois de aceito, o mesmo código (ou um mais velho) é recusado.
        """
        cifra = self._cifra()
        with self._conectar() as conn:
            linha = conn.execute(
                "select totp_segredo_cifrado, totp_ultimo_passo from mcp_auth.usuarios "
                "where id = %s and ativo and totp_ativo",
                (usuario_id,),
            ).fetchone()
            if linha is None:
                return False
            segredo = cifra.decifrar(str(linha[0]))
            ultimo = None if linha[1] is None else int(cast(int, linha[1]))
            passo = passo_aceito(segredo, codigo, self._relogio(), ultimo)
            if passo is None:
                return False
            # O "where" faz valer uma vez só mesmo com dois pedidos ao mesmo tempo.
            gravou = conn.execute(
                "update mcp_auth.usuarios set totp_ultimo_passo = %s "
                "where id = %s and (totp_ultimo_passo is null or totp_ultimo_passo < %s) "
                "returning id",
                (passo, usuario_id, passo),
            ).fetchone()
        return gravou is not None

    def verificar_recuperacao(self, usuario_id: int, codigo: str) -> bool:
        """Confere um código de recuperação de uma pessoa ativa com 2FA ligado e o gasta."""
        normalizado = normalizar_codigo_recuperacao(codigo)
        with self._conectar() as conn:
            ativa = conn.execute(
                "select 1 from mcp_auth.usuarios where id = %s and ativo and totp_ativo",
                (usuario_id,),
            ).fetchone()
            if ativa is None:
                return False
            guardados = conn.execute(
                "select id, codigo_hash from mcp_auth.codigos_recuperacao "
                "where usuario_id = %s and usado_em is null and revogado_em is null order by id",
                (usuario_id,),
            ).fetchall()
            if normalizado is None:
                self._gastar_tempo(codigo)
                return False
            achado: int | None = None
            for id_codigo, codigo_hash in guardados:  # confere todos, sem parar no primeiro
                try:
                    self._hasher.verify(str(codigo_hash), normalizado)
                except (VerificationError, InvalidHashError):
                    continue
                achado = int(cast(int, id_codigo))
            if achado is None:
                return False
            gastou = conn.execute(
                "update mcp_auth.codigos_recuperacao set usado_em = now() "
                "where id = %s and usado_em is null and revogado_em is null returning id",
                (achado,),
            ).fetchone()
        return gastou is not None

    def verificar_segundo_fator(self, usuario_id: int, codigo: str) -> bool:
        """Aceita o código do celular (6 dígitos) ou um código de recuperação."""
        if codigo.strip().isascii() and codigo.strip().isdigit():
            return self.verificar_totp(usuario_id, codigo)
        return self.verificar_recuperacao(usuario_id, codigo)

    def codigos_recuperacao_restantes(self, usuario_id: int) -> int:
        with self._conectar() as conn:
            linha = conn.execute(
                "select count(*) from mcp_auth.codigos_recuperacao "
                "where usuario_id = %s and usado_em is null and revogado_em is null",
                (usuario_id,),
            ).fetchone()
        return 0 if linha is None else int(cast(int, linha[0]))

    def _gastar_tempo(self, senha: str) -> None:
        try:
            self._hasher.verify(self._hash_falso, senha[:SENHA_MAXIMA])
        except (VerificationError, InvalidHashError):
            return


def _montar_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m mcp_atendimento usuario",
        description="Cadastro de quem pode usar o conector.",
    )
    sub = parser.add_subparsers(dest="comando", required=True)

    criar = sub.add_parser(
        "criar",
        help="cria uma pessoa e o 2FA dela (a senha é pedida sem aparecer na tela)",
    )
    criar.add_argument("--email", required=True)
    criar.add_argument("--nome", required=True)
    criar.add_argument("--papel", required=True, choices=PAPEIS)
    criar.add_argument("--sistema", help="padrão: o sistema do .env (MCP_SISTEMA)")

    desativar = sub.add_parser("desativar", help="tira o acesso de uma pessoa (não apaga)")
    desativar.add_argument("--email", required=True)

    totp = sub.add_parser(
        "totp",
        help="gera um 2FA novo e 8 códigos de recuperação (para quem trocou de celular)",
    )
    totp.add_argument("--email", required=True)

    senha = sub.add_parser(
        "senha",
        help="gera um link de uso único (30 minutos) para a pessoa criar uma senha nova",
    )
    senha.add_argument("--email", required=True)

    sub.add_parser("listar", help="mostra as pessoas cadastradas (nunca mostra senhas)")
    return parser


def _pedir_senha(ler_senha: Callable[[str], str]) -> str:
    senha = ler_senha("Senha: ")
    confirmacao = ler_senha("Repita a senha: ")
    if senha != confirmacao:
        raise UsuarioError("As duas senhas são diferentes. Nada foi criado.")
    return senha


TENTATIVAS_CONFIRMACAO = 3


def _configurar_totp(
    cadastro: CadastroUsuarios,
    email: str,
    ler_codigo: Callable[[str], str],
    saida: TextIO,
    erro: TextIO,
) -> bool:
    """Gera o 2FA, mostra uma vez só o que a pessoa precisa guardar e confirma com um código."""
    preparo = cadastro.preparar_totp(email)
    print(
        "\nCódigo do celular (2FA). Mostrado UMA vez; não fica em nenhum arquivo de log.",
        file=saida,
    )
    print("Abra um app de códigos (Google Authenticator, Microsoft Authenticator,", file=saida)
    print("1Password, Authy...) e adicione pelo endereço abaixo (ou digite a chave).", file=saida)
    print(qr_no_terminal(preparo.endereco_otpauth), file=saida)
    print(f"  Endereço: {preparo.endereco_otpauth}", file=saida)
    print(f"  Chave para digitar: {preparo.segredo}", file=saida)
    print("\nCódigos de recuperação (cada um vale uma vez; guarde em lugar seguro):", file=saida)
    for numero, codigo in enumerate(preparo.codigos_recuperacao, start=1):
        print(f"  {numero}. {codigo}", file=saida)
    for _ in range(TENTATIVAS_CONFIRMACAO):
        try:
            codigo = ler_codigo("\nDigite o código de 6 dígitos que o app mostra agora: ")
        except EOFError:
            break
        if not codigo.strip():
            break
        if cadastro.confirmar_totp(email, codigo):
            print("2FA ligado. A pessoa já pode entrar com senha e código.", file=saida)
            return True
        print("Esse código não bateu. Confira a hora do celular e tente de novo.", file=erro)
    print(
        "O 2FA ainda NÃO está ligado e a pessoa não consegue entrar. Para tentar de novo, rode: "
        f"python -m mcp_atendimento usuario totp --email {email}",
        file=erro,
    )
    return False


def qr_no_terminal(endereco: str) -> str:
    """O QR code do 2FA em texto, para a câmera do celular ler direto do terminal."""
    saida = io.StringIO()
    segno.make(endereco, error="m").terminal(out=saida, compact=True, border=2)
    return saida.getvalue().rstrip("\n")


def qr_svg(endereco: str) -> str:
    """O QR code do 2FA como SVG para ir dentro da página (sem serviço externo e sem estilo
    escrito na página, por causa da CSP)."""
    saida = io.BytesIO()
    segno.make(endereco, error="m").save(
        saida,
        kind="svg",
        xmldecl=False,
        svgns=False,
        scale=5,
        border=4,
        dark="#000",
        light="#fff",
        nl=False,
        omitsize=True,
        svgclass="qr",
        lineclass=None,
    )
    return saida.getvalue().decode("utf-8")


def _link_de_senha(cadastro: CadastroUsuarios, config: Config, email: str, saida: TextIO) -> None:
    from mcp_atendimento.oauth_provedor import endereco_base  # noqa: PLC0415 (evita importação em círculo)

    email = normalizar_email(email)
    pessoa = next((u for u in cadastro.listar() if u.email == email), None)
    if pessoa is None:
        raise UsuarioError("Não existe usuário com este e-mail.")
    token, tipo = cadastro.criar_link(pessoa.id, "senha", pessoa.sistema)
    o_que = (
        "criar a senha e ligar o código do celular"
        if tipo == "primeiro_acesso"
        else "criar uma senha nova (vai pedir o código do celular)"
    )
    print(f"Link para {pessoa.email} {o_que}.", file=saida)
    print(f"Vale {MINUTOS_DO_LINK} minutos e uma vez só. Mostrado UMA vez:", file=saida)
    print(f"  {endereco_base(config)}{CAMINHO_ACESSO}?t={token}", file=saida)
    print("O conector precisa estar ligado no modo HTTP para o link abrir.", file=saida)


def _imprimir_tabela(usuarios: Sequence[Usuario], saida: TextIO) -> None:
    if not usuarios:
        print("Nenhum usuário cadastrado.", file=saida)
        return
    cabecalho = ("id", "e-mail", "nome", "papel", "sistema", "ativo", "2fa")
    linhas = [
        (
            str(u.id),
            u.email,
            u.nome,
            u.papel,
            u.sistema,
            "sim" if u.ativo else "não",
            "sim" if u.totp_ativo else "não",
        )
        for u in usuarios
    ]
    larguras = [max(len(c), *(len(linha[i]) for linha in linhas)) for i, c in enumerate(cabecalho)]
    for linha in (cabecalho, *linhas):
        print("  ".join(c.ljust(larguras[i]) for i, c in enumerate(linha)).rstrip(), file=saida)


def main(
    argv: Sequence[str] | None = None,
    *,
    ler_senha: Callable[[str], str] = getpass.getpass,
    ler_codigo: Callable[[str], str] = input,
    saida: TextIO | None = None,
    erro: TextIO | None = None,
    env: dict[str, str] | None = None,
) -> int:
    saida = saida or sys.stdout
    erro = erro or sys.stderr
    args = _montar_parser().parse_args(argv)
    try:
        config = carregar(ambiente() if env is None else env)
        cadastro = CadastroUsuarios(config)
        if args.comando == "criar":
            cadastro.exigir_cifra()  # sem chave do 2FA não cria ninguém
            senha = _pedir_senha(ler_senha)
            usuario = cadastro.criar(
                args.email, args.nome, args.papel, args.sistema or config.sistema, senha
            )
            print(f"Usuário criado: {usuario.email} (papel {usuario.papel}).", file=saida)
            if not _configurar_totp(cadastro, usuario.email, ler_codigo, saida, erro):
                return 1
        elif args.comando == "totp":
            cadastro.exigir_cifra()
            if not _configurar_totp(
                cadastro, normalizar_email(args.email), ler_codigo, saida, erro
            ):
                return 1
        elif args.comando == "senha":
            _link_de_senha(cadastro, config, args.email, saida)
        elif args.comando == "desativar":
            if cadastro.desativar(args.email):
                print("Usuário desativado.", file=saida)
            else:
                print("Não existe usuário com este e-mail.", file=erro)
                return 1
        else:
            _imprimir_tabela(cadastro.listar(), saida)
    except (UsuarioError, ConfigError, TotpError) as problema:
        print(f"Erro: {problema}", file=erro)
        return 1
    except psycopg.OperationalError:
        print(
            "Erro: não consegui entrar no banco como atend_auth. Confira se o Postgres está "
            "ligado, se o banco foi criado (README, passo 3) e se MCP_AUTH_SENHA está no .env.",
            file=erro,
        )
        return 1
    return 0
