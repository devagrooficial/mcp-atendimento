"""Toda pergunta passa por aqui: limite, papel, leitura das conversas e registro.

Ordem: limite de perguntas; área liberada para o papel; parâmetros; registro ao alcance; leitura;
gravação no registro. Se o registro falhar, a resposta não é mostrada.

O registro guarda a pessoa, a ferramenta e o período. Nunca os valores, o que a pessoa digitou
nem dado de cliente. O cache fica só na memória, por poucos segundos, e só tem datas e lados.
"""

from __future__ import annotations

import logging
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from contextlib import closing
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from datetime import time as hora_do_dia
from typing import Any, TypeVar, cast

import psycopg

from mcp_atendimento.calculos import Atendimento, avisos_do_alcance
from mcp_atendimento.cofre import Cofre, CofreError, Ligacao, SemLigacaoError
from mcp_atendimento.config import Config
from mcp_atendimento.exportar_log import FUSO
from mcp_atendimento.limites import Contador, LimitesNoBanco, texto_espera
from mcp_atendimento.numeros import Alcance, Espera, GrandeDemaisError, Movimento, Numeros
from mcp_atendimento.periodo import ParametroError, Periodo
from mcp_atendimento.seguranca import RegistroSeguranca
from mcp_atendimento.sistema import ConfigSistema

Conexao = psycopg.Connection[tuple[Any, ...]]
T = TypeVar("T")
dia_zero = hora_do_dia()
MAX_LINHAS_NO_CACHE = 5000

MSG_LOG = (
    "Não consegui registrar a pergunta, então a resposta não foi mostrada. "
    "Tente de novo em instantes."
)
MSG_LIMITE_FALHOU = (
    "Não consegui conferir o limite de perguntas, então nada foi consultado, por segurança. "
    "Tente de novo em instantes."
)
MSG_PAPEL = "O seu papel não tem acesso a esta área. Peça ao dono, se precisar."
MSG_BANCO_FORA = "Não consegui ler as conversas guardadas. Tente de novo em instantes."
MSG_INESPERADO = "Algo inesperado aconteceu na conta, então não há número para mostrar."
MSG_GRANDE = "Há mensagens demais neste período. Peça um período menor."

_logger = logging.getLogger("mcp_atendimento.motor")


@dataclass(frozen=True)
class Resposta:
    """`codigo` vazio = deu certo."""

    ok: bool
    mensagem: str = ""
    codigo: str = ""
    dados: dict[str, Any] = field(default_factory=dict)
    origem: dict[str, Any] | None = None
    do_cache: bool = False
    espere_segundos: int = 0


@dataclass(frozen=True)
class Pedido:
    """Um pedido já conferido: o período que vai para o registro e a conta a fazer."""

    periodo: str
    calcular: Callable[[Leitor], tuple[dict[str, Any], int]]


class CacheDeLeitura:
    def __init__(self, segundos: int, maximo: int, relogio: Callable[[], float]) -> None:
        self._segundos, self._maximo, self._relogio = segundos, maximo, relogio
        self._itens: OrderedDict[tuple[Any, ...], tuple[float, Any]] = OrderedDict()
        self._trava = threading.Lock()
        self.geracao = 0

    def buscar(self, chave: tuple[Any, ...]) -> tuple[float, Any] | None:
        """(quando foi lido, dados), se ainda vale."""
        with self._trava:
            item = self._itens.get(chave)
            if item is None or not 0 <= self._relogio() - item[0] < self._segundos:
                self._itens.pop(chave, None)
                return None
            return item

    def guardar(self, chave: tuple[Any, ...], lido_em: float, dados: Any, geracao: int) -> None:
        """Leitura começada antes de um `esvaziar` não entra: podia ter o contato apagado."""
        if self._segundos <= 0:
            return
        with self._trava:
            if geracao != self.geracao:
                return
            if isinstance(dados, tuple) and len(dados) > MAX_LINHAS_NO_CACHE:
                return
            self._itens.pop(chave, None)
            while len(self._itens) >= self._maximo:
                self._itens.popitem(last=False)
            self._itens[chave] = (lido_em, dados)

    def esvaziar(self) -> None:
        with self._trava:
            self.geracao += 1
            self._itens.clear()


class Leitor:
    """O que as contas usam para ler as conversas. Só devolve datas, lados e marcadores."""

    def __init__(
        self,
        cofre: Cofre,
        numeros: Numeros,
        cache: CacheDeLeitura,
        relogio: Callable[[], float],
        hoje: date,
    ) -> None:
        self._cofre, self._numeros, self._cache = cofre, numeros, cache
        self._relogio = relogio
        self.hoje = hoje
        self.agora = datetime.fromtimestamp(relogio(), FUSO)
        self._ligacao: Ligacao | None = None
        self._atendimento: Atendimento | None = None
        self._lidos: list[float] = []
        self._do_banco = 0

    @property
    def atendimento(self) -> Atendimento:
        if self._atendimento is None:
            self._atendimento = self._cofre.atendimento()
        return self._atendimento

    def _ler(self, nome: str, dias: tuple[date, ...], ler: Callable[[str, datetime], T]) -> T:
        if self._ligacao is None:
            self._ligacao = self._cofre.ligacao()
            if self._ligacao is None:
                raise SemLigacaoError
        guarda = self.atendimento.dias_de_guarda
        # Trocar o número ou o prazo de guarda muda a chave: nada do antigo volta do cache.
        chave = (self._ligacao.numero_hash, self._ligacao.versao, guarda, nome, *dias)
        guardado = self._cache.buscar(chave)
        if guardado is not None:
            self._lidos.append(guardado[0])
            return cast(T, guardado[1])
        lido_em = self._relogio()
        corte = datetime.fromtimestamp(lido_em, FUSO) - timedelta(days=guarda)
        geracao = self._cache.geracao
        dados = ler(self._ligacao.numero_hash, corte)
        self._cache.guardar(chave, lido_em, dados, geracao)
        self._lidos.append(lido_em)
        self._do_banco += 1
        return dados

    @staticmethod
    def _limites(de: date, ate: date) -> tuple[datetime, datetime]:
        return (
            datetime.combine(de, dia_zero, FUSO),
            datetime.combine(ate + timedelta(days=1), dia_zero, FUSO),
        )

    def alcance(self) -> Alcance:
        return self._ler("alcance", (), self._numeros.alcance)

    def movimento(self, p: Periodo) -> tuple[Movimento, ...]:
        de, fim = self._limites(p.de, p.ate)
        return self._ler(
            "movimento", (p.de, p.ate), lambda n, c: self._numeros.movimento(n, c, de, fim)
        )

    def esperas(self, p: Periodo) -> tuple[Espera, ...]:
        de, fim = self._limites(p.de, p.ate)
        return self._ler(
            "esperas", (p.de, p.ate), lambda n, c: self._numeros.esperas(n, c, de, fim)
        )

    def esperas_abertas(self) -> tuple[Espera, ...]:
        """Tudo o que está guardado e segue sem resposta."""
        guarda = timedelta(days=self.atendimento.dias_de_guarda)
        de, fim = self._limites(self.hoje - guarda, self.hoje)
        return self._ler(
            "abertas", (), lambda n, c: self._numeros.esperas(n, c, de, fim, so_abertas=True)
        )

    @property
    def do_cache(self) -> bool:
        return bool(self._lidos) and self._do_banco == 0

    def origem(self) -> dict[str, Any] | None:
        if not self._lidos or self._ligacao is None:
            return None
        # A hora mais antiga entre as leituras usadas: a resposta nunca parece mais nova do que é.
        quando = datetime.fromtimestamp(min(self._lidos), FUSO)
        alcance = self.alcance()
        origem: dict[str, Any] = {
            "fonte": self._cofre.tipos[self._ligacao.tipo].nome,
            "consultado_em": quando.isoformat(timespec="seconds"),
            "dias_de_guarda": self.atendimento.dias_de_guarda,
        }
        for chave, valor in (
            ("ultima_mensagem_recebida_em", alcance.ultima_recebida),
            ("ultima_resposta_da_empresa_em", alcance.ultima_resposta),
        ):
            if valor is not None:
                origem[chave] = valor.astimezone(FUSO).isoformat()
        observacoes = []
        if self._ligacao.tipo == "ficticia":
            observacoes.append("Demonstração: todas as conversas são inventadas.")
        observacoes += avisos_do_alcance(alcance)
        if observacoes:
            origem["observacoes"] = observacoes
        return origem


class Motor:
    def __init__(
        self,
        config: Config,
        sistema: ConfigSistema,
        *,
        relogio: Callable[[], float] = time.time,
        cofre: Cofre | None = None,
        limites: Contador | None = None,
        seguranca: RegistroSeguranca | None = None,
    ) -> None:
        self._config = config
        self._sistema = sistema
        self._relogio = relogio
        self.cofre = cofre or Cofre(config)
        self._numeros = Numeros(config)
        self._limite = limites or LimitesNoBanco(config, relogio)
        self._seguranca = seguranca
        self._cache = CacheDeLeitura(config.cache_segundos, config.cache_max_itens, relogio)
        # Nunca usa o socket do administrador: entra pela rede local, com senha.
        self._host = "localhost" if config.pg_host.startswith("/") else config.pg_host

    def esquecer(self) -> None:
        """Depois de apagar um contato: nada dele volta do cache."""
        self._cache.esvaziar()

    def hoje(self) -> date:
        return datetime.fromtimestamp(self._relogio(), FUSO).date()

    def executar(
        self, usuario: str, papel: str, ferramenta: str, preparar: Callable[[date], Pedido]
    ) -> Resposta:
        if not usuario.strip():
            raise ValueError("O usuário da pergunta é obrigatório.")
        inicio = time.perf_counter()

        def recusar(codigo: str, mensagem: str, espere: int = 0) -> Resposta:
            self._gravar_sem_falhar(usuario, ferramenta, "", None, True, mensagem, inicio)
            return Resposta(False, mensagem, codigo, espere_segundos=espere)

        try:
            decisao = self._limite.verificar(self._sistema.sistema, usuario)
        except Exception as erro:
            _logger.error("Falha ao contar o limite de perguntas (%s).", type(erro).__name__)
            return recusar("limite", MSG_LIMITE_FALHOU)
        if not decisao.permitido:
            return recusar(
                "limite",
                self._texto_limite(decisao.motivo, decisao.espere_segundos),
                decisao.espere_segundos,
            )
        if ferramenta not in self._sistema.views_do_papel(papel):
            if self._seguranca is not None:
                self._seguranca.registrar_sem_falhar(
                    "consulta:area_fora_do_papel", "mcp", email=usuario
                )
            return recusar("papel", MSG_PAPEL)
        hoje = self.hoje()
        try:
            pedido = preparar(hoje)
        except ParametroError as erro:
            return recusar("parametro", str(erro))
        return self._responder(usuario, ferramenta, pedido, hoje, inicio)

    def _responder(
        self, usuario: str, ferramenta: str, pedido: Pedido, hoje: date, inicio: float
    ) -> Resposta:
        registro = self._abrir_registro()
        if registro is None:
            return Resposta(False, MSG_LOG, "log")
        with closing(registro):
            leitor = Leitor(self.cofre, self._numeros, self._cache, self._relogio, hoje)
            falha: tuple[str, str] | None = None
            dados: dict[str, Any] = {}
            linhas = 0
            origem = None
            try:
                dados, linhas = pedido.calcular(leitor)
                origem = leitor.origem()
            except SemLigacaoError as erro:
                falha = ("sem_ligacao", str(erro))
            except CofreError as erro:
                falha = ("ligacao", str(erro))
            except GrandeDemaisError:
                falha = ("periodo_grande", MSG_GRANDE)
            except psycopg.Error as erro:
                _logger.error("Falha ao ler o banco (%s).", type(erro).__name__)
                falha = ("banco", MSG_BANCO_FORA)
            except Exception as erro:
                # Erro nosso: sem número e sem detalhe para fora.
                _logger.error("Falha inesperada em %s (%s).", ferramenta, type(erro).__name__)
                falha = ("inesperado", MSG_INESPERADO)
            try:
                self._gravar(
                    registro,
                    usuario,
                    ferramenta,
                    pedido.periodo,
                    None if falha else linhas,
                    False,
                    falha[1] if falha else None,
                    inicio,
                    leitor.do_cache and falha is None,
                )
            except psycopg.Error as erro:
                _logger.error("Não gravei a pergunta no registro (%s).", type(erro).__name__)
                return Resposta(False, MSG_LOG, "log")
        if falha is not None:
            return Resposta(False, falha[1], falha[0])
        return Resposta(True, dados=dados, origem=origem, do_cache=leitor.do_cache)

    def _texto_limite(self, motivo: str, segundos: int) -> str:
        espera = texto_espera(segundos)
        if motivo == "dia":
            return (
                f"Você chegou ao limite de {self._config.limite_por_dia} perguntas por dia "
                f"(contadas nas últimas 24 horas). Espere cerca de {espera} e tente de novo."
            )
        return (
            f"Muitas perguntas em pouco tempo (máximo {self._config.limite_por_minuto} por "
            f"minuto). Espere {espera} e tente de novo."
        )

    # --- registro ---

    def _conectar(self) -> Conexao:
        return psycopg.connect(
            host=self._host,
            port=self._config.pg_port,
            dbname=self._config.pg_database,
            user=self._config.registro_usuario,
            password=self._config.registro_senha,
            connect_timeout=5,
            application_name="mcp-atendimento",
        )

    def _abrir_registro(self) -> Conexao | None:
        """Confere, antes de ler as conversas, que dá para registrar."""
        conn: Conexao | None = None
        try:
            conn = self._conectar()
            pode = conn.execute(
                "select has_table_privilege(current_user, 'mcp_log.consultas', 'INSERT')"
            ).fetchone()
            conn.rollback()
            if pode and pode[0] is True:
                return conn
        except psycopg.Error as erro:
            _logger.error("Registro indisponível (%s).", type(erro).__name__)
        if conn is not None:
            conn.close()
        return None

    def _gravar(
        self,
        conn: Conexao,
        usuario: str,
        ferramenta: str,
        periodo: str,
        linhas: int | None,
        recusada: bool,
        motivo: str | None,
        inicio: float,
        cache: bool,
    ) -> None:
        conn.execute(
            "insert into mcp_log.consultas (usuario, sistema, ferramenta, periodo, linhas, "
            "recusada, motivo, duracao_ms, cache) values (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (
                usuario,
                self._sistema.sistema,
                ferramenta,
                periodo,
                linhas,
                recusada,
                motivo,
                int((time.perf_counter() - inicio) * 1000),
                cache,
            ),
        )
        conn.commit()

    def _gravar_sem_falhar(
        self,
        usuario: str,
        ferramenta: str,
        periodo: str,
        linhas: int | None,
        recusada: bool,
        motivo: str,
        inicio: float,
    ) -> None:
        """Para recusas: nada foi lido, então a recusa vale mesmo se o registro falhar."""
        try:
            with closing(self._conectar()) as conn:
                self._gravar(
                    conn, usuario, ferramenta, periodo, linhas, recusada, motivo, inicio, False
                )
        except psycopg.Error as erro:
            _logger.error("Não gravei a recusa no registro (%s).", type(erro).__name__)
