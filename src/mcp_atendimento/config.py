"""Configuração lida de variáveis de ambiente. Nenhum segredo fica no código."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from cryptography.fernet import Fernet

RAIZ_PROJETO = Path(__file__).resolve().parents[2]
SISTEMA_PADRAO = "minha-empresa"


class ConfigError(Exception):
    """Falta alguma variável obrigatória ou o valor é inválido."""


def ler_dotenv(caminho: Path) -> dict[str, str]:
    """Lê um arquivo .env simples (CHAVE=valor). Arquivo ausente vira dicionário vazio."""
    if not caminho.is_file():
        return {}
    valores: dict[str, str] = {}
    for linha in caminho.read_text(encoding="utf-8").splitlines():
        linha = linha.strip()
        if not linha or linha.startswith("#") or "=" not in linha:
            continue
        chave, _, valor = linha.partition("=")
        valores[chave.strip()] = valor.strip().strip("\"'")
    return valores


def ambiente() -> dict[str, str]:
    """Variáveis do .env do projeto, com as do processo valendo mais."""
    return {**ler_dotenv(RAIZ_PROJETO / ".env"), **os.environ}


COMANDO_NOVA_CHAVE = (
    'uv run python -c "from cryptography.fernet import Fernet; '
    'print(Fernet.generate_key().decode())"'
)


def _inteiro(env: Mapping[str, str], nome: str, padrao: int) -> int:
    bruto = env.get(nome)
    if bruto is None or bruto == "":
        return padrao
    try:
        valor = int(bruto)
    except ValueError as erro:
        raise ConfigError(f"{nome} precisa ser um número inteiro.") from erro
    if valor <= 0:
        raise ConfigError(f"{nome} precisa ser maior que zero.")
    return valor


def _sim_ou_nao(env: Mapping[str, str], nome: str) -> bool:
    """Vazio ou 0 = não; 1 = sim. Qualquer outra coisa impede o conector de subir."""
    bruto = env.get(nome, "").strip()
    if bruto in {"", "0"}:
        return False
    if bruto == "1":
        return True
    raise ConfigError(f"{nome} precisa ser 1 (sim) ou 0 (não).")


def _inteiro_opcional(env: Mapping[str, str], nome: str) -> int | None:
    """Vazio ou ausente = sem limite; se vier algo, precisa ser um inteiro maior que zero."""
    if not env.get(nome, "").strip():
        return None
    return _inteiro(env, nome, 1)


def _inteiro_entre(env: Mapping[str, str], nome: str, padrao: int, minimo: int, maximo: int) -> int:
    bruto = env.get(nome)
    if bruto is None or bruto.strip() == "":
        return padrao
    try:
        valor = int(bruto)
    except ValueError as erro:
        raise ConfigError(f"{nome} precisa ser um número inteiro.") from erro
    if not minimo <= valor <= maximo:
        raise ConfigError(f"{nome} precisa estar entre {minimo} e {maximo}.")
    return valor


def _obrigatoria(env: Mapping[str, str], nome: str) -> str:
    valor = env.get(nome, "")
    if not valor:
        raise ConfigError(f"Falta a variável de ambiente {nome}.")
    return valor


@dataclass(frozen=True, repr=False)
class Config:
    pg_host: str
    pg_port: int
    pg_database: str
    registro_usuario: str
    registro_senha: str
    auth_usuario: str
    auth_senha: str
    limite_por_minuto: int
    http_host: str
    http_porta: int
    usuario_dev: str
    sistema: str
    chave_totp: str = ""
    papel_dev: str = "dono"
    relatorio_usuario: str = "atend_relatorio"
    relatorio_senha: str = ""
    # Role da ligação com o WhatsApp, do horário e das regras da empresa (schema mcp_config).
    config_usuario: str = "atend_config"
    config_senha: str = ""
    # Grava os avisos da Meta e mostra a lista de espera ao dono (schema mcp_conversas).
    conversas_usuario: str = "atend_conversas"
    conversas_senha: str = ""
    # Só lê datas e lados das mensagens, para responder ao Claude.
    numeros_usuario: str = "atend_numeros"
    numeros_senha: str = ""
    # Cifra a credencial do WhatsApp. Diferente das outras: uma vazar não abre a outra.
    chave_ligacao: str = ""
    # Cifra nome e telefone dos contatos e embaralha os identificadores da Meta.
    chave_contatos: str = ""
    # Mostra o WhatsApp de mentira no painel. Só para desenvolvimento e demonstração.
    ligacao_ficticia: bool = False
    limite_por_dia: int | None = None
    cache_segundos: int = 60
    cache_max_itens: int = 100
    url_base: str = ""
    hosts_retorno: tuple[str, ...] = ()
    bloqueio_max_usuario: int = 5
    bloqueio_max_ip: int = 20
    bloqueio_minutos: int = 15
    # Atrás do Caddy na VPS: a origem vem do X-Forwarded-For (ver proxy.py).
    proxy_confiavel: bool = False

    def __repr__(self) -> str:
        return (
            f"Config(banco={self.pg_database!r}, host={self.pg_host!r}, sistema={self.sistema!r})"
        )


def chave_fernet(valor: str, nome: str) -> Fernet:
    try:
        return Fernet(valor.strip().encode("ascii"))
    except (ValueError, TypeError, UnicodeEncodeError):
        raise ConfigError(
            f"{nome} está vazia ou não é uma chave válida, e sem ela não guardo nada. "
            f"Gere uma e cole no .env:\n  {COMANDO_NOVA_CHAVE}"
        ) from None


def conferir_chaves(config: Config) -> None:
    """Três chaves, três serviços: a mesma chave em dois lugares junta os dois vazamentos."""
    chaves = [config.chave_totp, config.chave_ligacao, config.chave_contatos]
    usadas = [c.strip() for c in chaves if c.strip()]
    if len(set(usadas)) != len(usadas):
        raise ConfigError(
            "MCP_CHAVE_TOTP, MCP_CHAVE_LIGACAO e MCP_CHAVE_CONTATOS precisam ser diferentes."
        )


def carregar(env: Mapping[str, str] | None = None) -> Config:
    """Monta a configuração. Sem argumento, usa as variáveis do processo."""
    e = os.environ if env is None else env
    return Config(
        pg_host=e.get("PGHOST", "localhost"),
        pg_port=_inteiro(e, "PGPORT", 5432),
        pg_database=e.get("MCP_DB_NOME", "mcp_atendimento"),
        registro_usuario=e.get("MCP_REGISTRO_USUARIO", "atend_registro"),
        registro_senha=_obrigatoria(e, "MCP_REGISTRO_SENHA"),
        auth_usuario=e.get("MCP_AUTH_USUARIO", "atend_auth"),
        auth_senha=e.get("MCP_AUTH_SENHA", ""),
        limite_por_minuto=_inteiro(e, "MCP_LIMITE_POR_MINUTO", 30),
        http_host=e.get("MCP_HTTP_HOST", "127.0.0.1"),
        http_porta=_inteiro(e, "MCP_HTTP_PORTA", 8768),
        usuario_dev=e.get("MCP_USUARIO_DEV", "dev-local"),
        sistema=e.get("MCP_SISTEMA", "").strip() or SISTEMA_PADRAO,
        chave_totp=e.get("MCP_CHAVE_TOTP", ""),
        papel_dev=e.get("MCP_PAPEL_DEV", "dono").strip(),
        relatorio_usuario=e.get("MCP_RELATORIO_USUARIO", "atend_relatorio"),
        relatorio_senha=e.get("MCP_RELATORIO_SENHA", ""),
        config_usuario=e.get("MCP_CONFIG_USUARIO", "atend_config"),
        config_senha=e.get("MCP_CONFIG_SENHA", ""),
        conversas_usuario=e.get("MCP_CONVERSAS_USUARIO", "atend_conversas"),
        conversas_senha=e.get("MCP_CONVERSAS_SENHA", ""),
        numeros_usuario=e.get("MCP_NUMEROS_USUARIO", "atend_numeros"),
        numeros_senha=e.get("MCP_NUMEROS_SENHA", ""),
        chave_ligacao=e.get("MCP_CHAVE_LIGACAO", ""),
        chave_contatos=e.get("MCP_CHAVE_CONTATOS", ""),
        ligacao_ficticia=_sim_ou_nao(e, "MCP_LIGACAO_FICTICIA"),
        limite_por_dia=_inteiro_opcional(e, "MCP_LIMITE_POR_DIA"),
        cache_segundos=_inteiro_entre(e, "MCP_CACHE_SEGUNDOS", 60, 0, 3600),
        cache_max_itens=_inteiro_entre(e, "MCP_CACHE_MAX_ITENS", 100, 1, 10_000),
        url_base=e.get("MCP_URL_BASE", "").strip().rstrip("/"),
        proxy_confiavel=_sim_ou_nao(e, "MCP_PROXY_CONFIAVEL"),
        hosts_retorno=tuple(
            h.strip().lower() for h in e.get("MCP_OAUTH_HOSTS_RETORNO", "").split(",") if h.strip()
        ),
        bloqueio_max_usuario=_inteiro_entre(e, "MCP_BLOQUEIO_MAX_POR_USUARIO", 5, 1, 1000),
        bloqueio_max_ip=_inteiro_entre(e, "MCP_BLOQUEIO_MAX_POR_IP", 20, 0, 10_000),
        bloqueio_minutos=_inteiro_entre(e, "MCP_BLOQUEIO_MINUTOS", 15, 1, 1440),
    )
