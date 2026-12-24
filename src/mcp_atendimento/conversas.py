"""Guarda e apaga o que chega do WhatsApp. É o único lugar que mexe em nome e telefone.

Nome e telefone ficam cifrados (Fernet) e os identificadores viram HMAC, com MCP_CHAVE_CONTATOS,
que mora fora do banco. Só o painel do dono decifra; as ferramentas do Claude usam `numeros.py`,
com outra role, que não enxerga estas colunas.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import re
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
from cryptography.fernet import Fernet, InvalidToken

from mcp_atendimento.avisos import Contato, Mensagem, Troca
from mcp_atendimento.config import Config, ConfigError, chave_fernet
from mcp_atendimento.numeros import SQL_ALCANCE, Alcance

_logger = logging.getLogger("mcp_atendimento.conversas")
Conexao = psycopg.Connection[tuple[Any, ...]]
MAX_NA_LISTA = 200
MAX_ACHADOS = 20
LOTE_DA_LIMPEZA = 5000
# A Meta tenta reenviar por 7 dias e entrega em até 30: depois disso a marca não serve mais.
DIAS_DA_MARCA = 31
INTERVALO_DA_LIMPEZA = 3600.0

# Um eco que falhou nunca conta; o que estava sem classificação recebe a que chegar depois.
_GRAVAR = """
insert into mcp_conversas.mensagens (contato_id, id_hash, quando, lado) values (%s, %s, %s, %s)
on conflict (contato_id, id_hash) do update set
    quando = least(mcp_conversas.mensagens.quando, excluded.quando),
    lado = case
        when 'falhou' in (mcp_conversas.mensagens.lado, excluded.lado) then 'falhou'
        when mcp_conversas.mensagens.lado = 'indefinido' then excluded.lado
        else mcp_conversas.mensagens.lado
    end
"""


@dataclass(frozen=True)
class Esperando:
    contato: int
    nome: str = field(repr=False)
    telefone: str = field(repr=False)
    desde: datetime
    mensagens: int


@dataclass(frozen=True)
class Achado:
    contato: int
    nome: str = field(repr=False)
    telefone: str = field(repr=False)
    ultima: datetime


def canonico(telefone: str) -> str:
    """A Meta escreve celular do Brasil com ou sem o nono dígito: aqui vale sempre sem.

    Só tira o 9 de celular (número local começando de 6 a 9). Telefone fixo fica como está."""
    if re.fullmatch(r"55[0-9]{2}9[6-9][0-9]{7}", telefone):
        return telefone[:4] + telefone[5:]
    return telefone


def telefones_possiveis(digitado: str) -> tuple[str, ...]:
    """O que o dono digitou, como está e com o 55 do Brasil na frente."""
    if re.search(r"[^0-9 +().-]", digitado):
        return ()
    numeros = re.sub(r"[^0-9]", "", digitado)
    if not 8 <= len(numeros) <= 15:
        return ()
    achados = {canonico(numeros)}
    if len(numeros) in (10, 11):
        achados.add(canonico("55" + numeros))
    return tuple(sorted(achados))


class Conversas:
    def __init__(self, config: Config, relogio: Callable[[], float] = time.time) -> None:
        if not config.conversas_senha:
            raise ConfigError("Falta a variável de ambiente MCP_CONVERSAS_SENHA.")
        self._config = config
        self._relogio = relogio
        self._fernet: Fernet = chave_fernet(config.chave_contatos, "MCP_CHAVE_CONTATOS")
        self._chave = config.chave_contatos.strip().encode()
        self._host = "localhost" if config.pg_host.startswith("/") else config.pg_host

    def _conectar(self) -> Conexao:
        return psycopg.connect(
            host=self._host,
            port=self._config.pg_port,
            dbname=self._config.pg_database,
            user=self._config.conversas_usuario,
            password=self._config.conversas_senha,
            connect_timeout=5,
            application_name="mcp-atendimento-conversas",
        )

    def _hash(self, tipo: str, valor: str | None) -> str | None:
        if valor is None:
            return None
        if tipo == "telefone":
            valor = canonico(valor)
        texto = f"{tipo}:{self._config.sistema}:{valor}".encode()
        return hmac.new(self._chave, texto, hashlib.sha256).hexdigest()

    def _cifrar(self, valor: str | None) -> str | None:
        return None if valor is None else self._fernet.encrypt(valor.encode()).decode("ascii")

    def _decifrar(self, valor: object) -> str:
        if valor is None:
            return ""
        try:
            return self._fernet.decrypt(str(valor).encode("ascii")).decode()
        except InvalidToken:
            return ""

    def corte(self, dias: int) -> datetime:
        """Mais antigo do que isto já venceu, mesmo que a limpeza ainda não tenha passado."""
        return datetime.fromtimestamp(self._relogio(), UTC) - timedelta(days=dias)

    # --- receber ---

    def guardar(self, numero: str, achados: Sequence[Mensagem | Troca], dias: int) -> int:
        """Tudo ou nada: se o banco falhar, a Meta manda o aviso de novo."""
        corte = self.corte(dias)
        futuro = datetime.fromtimestamp(self._relogio(), UTC) + timedelta(minutes=10)
        gravadas = 0
        if not achados:
            return 0
        with self._conectar() as conn:
            # Um aviso por vez por empresa: dois avisos do mesmo contato novo não o duplicam.
            self._travar(conn)
            for achado in achados:
                if isinstance(achado, Troca):
                    self._trocar(conn, numero, achado)
                elif not achado.nova:
                    self._completar(conn, numero, achado)
                elif corte < achado.quando <= futuro and not self._pediu_para_sair(conn, achado):
                    contato = self._contato(conn, numero, achado.contato, achado.quando)
                    conn.execute(
                        _GRAVAR,
                        (contato, self._hash("msg", achado.id), achado.quando, achado.lado),
                    )
                    gravadas += 1
        return gravadas

    def _travar(self, conn: Conexao) -> None:
        """Receber, limpar e apagar, um de cada vez por empresa."""
        conn.execute(
            "select pg_advisory_xact_lock(hashtextextended(%s, 2))", (self._config.sistema,)
        )

    def _pediu_para_sair(self, conn: Conexao, m: Mensagem) -> bool:
        """Mensagem de antes do pedido não volta. Recibo de entrega também não, com qualquer hora:
        a hora dele é a do recibo, e a mensagem pode ser de antes."""
        hashes = [
            self._hash("usuario", m.contato.usuario),
            self._hash("telefone", m.contato.telefone),
        ]
        linha = conn.execute(
            "select exists (select 1 from mcp_conversas.apagados where sistema = %s "
            "and hash = any(%s) and (%s or apagado_em >= %s))",
            (self._config.sistema, hashes, m.recibo, m.quando),
        ).fetchone()
        return bool(linha and linha[0])

    def _mais_nova(self, conn: Conexao, contato: int) -> datetime | None:
        linha = conn.execute(
            "select max(quando) from mcp_conversas.mensagens where contato_id = %s", (contato,)
        ).fetchone()
        return None if linha is None else linha[0]

    def _completar(self, conn: Conexao, numero: str, m: Mensagem) -> None:
        conn.execute(
            "update mcp_conversas.mensagens m set lado = %s from mcp_conversas.contatos c "
            "where c.id = m.contato_id and c.sistema = %s and c.numero_hash = %s "
            "and m.id_hash = %s and m.lado = 'indefinido'",
            (m.lado, self._config.sistema, numero, self._hash("msg", m.id)),
        )

    def _achar(self, conn: Conexao, numero: str, coluna: str, valor: str | None) -> int | None:
        if valor is None:
            return None
        consulta: Any = (
            f"select id from mcp_conversas.contatos where sistema = %s and numero_hash = %s "  # noqa: S608
            f"and {coluna} = %s"
        )
        linha = conn.execute(consulta, (self._config.sistema, numero, valor)).fetchone()
        return None if linha is None else int(linha[0])

    def _contato(self, conn: Conexao, numero: str, c: Contato, quando: datetime) -> int:
        usuario, telefone = self._hash("usuario", c.usuario), self._hash("telefone", c.telefone)
        achado = self._achar(conn, numero, "usuario_hash", usuario)
        do_telefone = self._achar(conn, numero, "telefone_hash", telefone)
        if do_telefone is not None and do_telefone != achado:
            if not self._outra_pessoa(conn, do_telefone, usuario):
                if achado is None:
                    achado = do_telefone
                else:
                    self._mover(conn, do_telefone, achado)
            elif (self._mais_nova(conn, do_telefone) or quando) <= quando:
                # Número reaproveitado por outra pessoa: o contato antigo fica sem o telefone.
                conn.execute(
                    "update mcp_conversas.contatos set telefone_hash = null, "
                    "telefone_cifrado = null where id = %s",
                    (do_telefone,),
                )
            else:
                telefone = None  # aviso atrasado: hoje o número já é de outra pessoa
        nome = self._cifrar(c.nome)
        fone = None if telefone is None else self._cifrar(c.telefone)
        if achado is None:
            linha = conn.execute(
                "insert into mcp_conversas.contatos (sistema, numero_hash, usuario_hash, "
                "telefone_hash, nome_cifrado, telefone_cifrado) values (%s, %s, %s, %s, %s, %s) "
                "returning id",
                (self._config.sistema, numero, usuario, telefone, nome, fone),
            ).fetchone()
            assert linha is not None  # noqa: S101 (insert com returning sempre devolve)
            return int(linha[0])
        # Aviso atrasado só preenche o que falta; não troca o nome e o telefone de hoje.
        atual = (self._mais_nova(conn, achado) or quando) <= quando
        conn.execute(
            "update mcp_conversas.contatos set usuario_hash = coalesce(usuario_hash, %(u)s), "
            "telefone_hash = case when %(atual)s then coalesce(%(t)s, telefone_hash) "
            "else coalesce(telefone_hash, %(t)s) end, "
            "nome_cifrado = case when %(atual)s then coalesce(%(n)s, nome_cifrado) "
            "else coalesce(nome_cifrado, %(n)s) end, "
            "telefone_cifrado = case when %(atual)s then coalesce(%(f)s, telefone_cifrado) "
            "else coalesce(telefone_cifrado, %(f)s) end where id = %(id)s",
            {"u": usuario, "t": telefone, "n": nome, "f": fone, "id": achado, "atual": atual},
        )
        return achado

    def _outra_pessoa(self, conn: Conexao, contato: int, usuario: str | None) -> bool:
        linha = conn.execute(
            "select usuario_hash from mcp_conversas.contatos where id = %s", (contato,)
        ).fetchone()
        dono = None if linha is None else linha[0]
        return dono is not None and usuario is not None and dono != usuario

    def _mover(self, conn: Conexao, de: int, para: int) -> None:
        """Dois registros da mesma pessoa viram um."""
        conn.execute(
            "insert into mcp_conversas.mensagens (contato_id, id_hash, quando, lado) "
            "select %s, id_hash, quando, lado from mcp_conversas.mensagens where contato_id = %s "
            "on conflict do nothing",
            (para, de),
        )
        conn.execute("delete from mcp_conversas.contatos where id = %s", (de,))

    def _trocar(self, conn: Conexao, numero: str, t: Troca) -> None:
        era = self._hash("usuario", t.antes.usuario)
        antes = self._achar(conn, numero, "usuario_hash", era)
        if antes is None:
            antes = self._achar(
                conn, numero, "telefone_hash", self._hash("telefone", t.antes.telefone)
            )
            # O telefone antigo pode já ser de outra pessoa: aí não é este contato.
            if antes is not None and self._outra_pessoa(conn, antes, era):
                return
        if antes is None:
            return
        usuario = self._hash("usuario", t.depois.usuario)
        telefone = self._hash("telefone", t.depois.telefone)
        novo = self._achar(conn, numero, "usuario_hash", usuario)
        if novo is not None and novo != antes:
            self._mover(conn, antes, novo)  # a mensagem do número novo chegou antes deste aviso
            return
        if self._achar(conn, numero, "telefone_hash", telefone) not in (None, antes):
            telefone = None
        conn.execute(
            "update mcp_conversas.contatos set usuario_hash = coalesce(%s, usuario_hash), "
            "telefone_hash = coalesce(%s, telefone_hash), "
            "telefone_cifrado = coalesce(%s, telefone_cifrado) where id = %s",
            (
                usuario,
                telefone,
                None if telefone is None else self._cifrar(t.depois.telefone),
                antes,
            ),
        )

    # --- painel do dono ---

    def esperando(self, numero: str, dias: int) -> tuple[list[Esperando], int, Alcance]:
        """(os que esperam há mais tempo, quantos ao todo, o que está guardado)."""
        with self._conectar() as conn:
            conn.read_only = True
            linhas = conn.execute(
                "with m as (select c.id, m.quando, m.lado, max(m.quando) filter "
                "(where m.lado = 'empresa') over (partition by c.id) as respondida "
                "from mcp_conversas.contatos c "
                "join mcp_conversas.mensagens m on m.contato_id = c.id "
                "where c.sistema = %s and c.numero_hash = %s and m.quando > %s "
                "and m.lado in ('cliente', 'empresa')), "
                "e as (select id, min(quando) as desde, count(*) as quantas from m "
                "where lado = 'cliente' and (respondida is null or quando > respondida) "
                "group by id) "
                "select e.id, c.nome_cifrado, c.telefone_cifrado, e.desde, e.quantas, "
                "count(*) over () from e join mcp_conversas.contatos c using (id) "
                "order by e.desde, e.id limit %s",
                (self._config.sistema, numero, self.corte(dias), MAX_NA_LISTA),
            ).fetchall()
            alcance = conn.execute(
                SQL_ALCANCE, (self._config.sistema, numero, self.corte(dias))
            ).fetchone()
        assert alcance is not None  # noqa: S101 (soma sem agrupamento sempre devolve uma linha)
        lista = [
            Esperando(i, self._decifrar(n), self._decifrar(t), d, q) for i, n, t, d, q, _ in linhas
        ]
        return lista, (int(linhas[0][5]) if linhas else 0), Alcance(*alcance)

    def procurar(self, quem: str) -> tuple[list[Achado], bool]:
        """Pelo telefone, por 'Cliente 12' ou por parte do nome. (achados, se havia mais)."""
        quem = " ".join(quem.split())
        marcador = re.fullmatch(r"cliente ([0-9]{1,15})", quem, re.IGNORECASE)
        fones = [self._hash("telefone", t) for t in telefones_possiveis(quem)]
        consulta = (
            "select c.id, c.nome_cifrado, c.telefone_cifrado, coalesce((select max(m.quando) "
            "from mcp_conversas.mensagens m where m.contato_id = c.id), c.criado_em) as ultima "
            "from mcp_conversas.contatos c where c.sistema = %s "
            "and (%s::bigint is null or c.id = %s) and (%s or c.telefone_hash = any(%s)) "
            "order by ultima desc, c.id"
        )
        alvo = int(marcador[1]) if marcador else None
        parte = quem.casefold()
        if not (marcador or fones) and len(parte) < 2:
            return [], False
        achados: list[Achado] = []
        with self._conectar() as conn:
            conn.read_only = True
            por_nome = not (marcador or fones)
            for i, nome, fone, ultima in conn.execute(
                consulta, (self._config.sistema, alvo, alvo, not fones, fones)
            ):
                legivel = self._decifrar(nome)
                if por_nome and parte not in legivel.casefold():
                    continue
                if len(achados) == MAX_ACHADOS:
                    return achados, True
                achados.append(Achado(i, legivel, self._decifrar(fone), ultima))
        return achados, False

    def apagar_contato(self, contato: int) -> int:
        """Apaga a pessoa em todos os números que a empresa já ligou e deixa só a marca da saída."""
        agora = datetime.fromtimestamp(self._relogio(), UTC)
        with self._conectar() as conn:
            self._travar(conn)
            linhas = conn.execute(
                "delete from mcp_conversas.contatos c using mcp_conversas.contatos alvo "
                "where alvo.id = %s and alvo.sistema = %s and c.sistema = alvo.sistema "
                "and (c.id = alvo.id or c.usuario_hash = alvo.usuario_hash "
                "or c.telefone_hash = alvo.telefone_hash) "
                "returning c.usuario_hash, c.telefone_hash",
                (contato, self._config.sistema),
            ).fetchall()
            for marca in {h for linha in linhas for h in linha if h is not None}:
                conn.execute(
                    "insert into mcp_conversas.apagados (sistema, hash, apagado_em) "
                    "values (%s, %s, %s) on conflict (sistema, hash) "
                    "do update set apagado_em = excluded.apagado_em",
                    (self._config.sistema, marca, agora),
                )
        return len(linhas)

    # --- limpeza ---

    def limpar(self, dias: int) -> int:
        """Apaga de vez as mensagens vencidas e os contatos que ficaram sem nenhuma.

        Em lotes, cada um gravado: volume grande não estoura o tempo do banco nem desfaz tudo."""
        corte = self.corte(dias)
        mensagens = self._em_lotes(
            "delete from mcp_conversas.mensagens where (contato_id, id_hash) in "
            "(select m.contato_id, m.id_hash from mcp_conversas.mensagens m "
            "join mcp_conversas.contatos c on c.id = m.contato_id "
            "where c.sistema = %s and m.quando <= %s limit %s)",
            (self._config.sistema, corte, LOTE_DA_LIMPEZA),
        )
        self._em_lotes(
            "delete from mcp_conversas.contatos where id in "
            "(select c.id from mcp_conversas.contatos c where c.sistema = %s and not exists "
            "(select 1 from mcp_conversas.mensagens m where m.contato_id = c.id) limit %s)",
            (self._config.sistema, LOTE_DA_LIMPEZA),
        )
        self._em_lotes(
            "delete from mcp_conversas.apagados where (sistema, hash) in "
            "(select sistema, hash from mcp_conversas.apagados "
            "where sistema = %s and apagado_em <= %s limit %s)",
            (self._config.sistema, self.corte(DIAS_DA_MARCA), LOTE_DA_LIMPEZA),
        )
        return mensagens

    def _em_lotes(self, comando: str, valores: tuple[object, ...]) -> int:
        texto: Any = comando
        total = 0
        with self._conectar() as conn:
            while True:
                with conn.transaction():
                    self._travar(conn)
                    feitas = conn.execute(texto, valores).rowcount
                total += feitas
                if feitas < LOTE_DA_LIMPEZA:
                    return total


def ligar_limpeza(
    conversas: Conversas, dias: Callable[[], int], parar: threading.Event | None = None
) -> threading.Thread:
    """Roda ao subir e a cada hora, mesmo que nenhuma mensagem chegue."""
    parar = parar or threading.Event()

    def rodar() -> None:
        while True:
            try:
                conversas.limpar(dias())
            except Exception as erro:
                _logger.error(
                    "Não consegui limpar as mensagens vencidas (%s).", type(erro).__name__
                )
            if parar.wait(INTERVALO_DA_LIMPEZA):
                return

    fio = threading.Thread(target=rodar, name="limpeza", daemon=True)
    fio.start()
    return fio
