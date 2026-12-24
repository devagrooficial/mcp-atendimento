"""Cria ou atualiza os bancos do conector no Postgres local. Pode ser rodado de novo.

Uso: uv run python scripts/criar_banco.py [--bancos mcp_atendimento mcp_atendimento_teste]
Precisa de PGHOST (pasta do socket do Postgres) e das senhas das roles no .env.
"""

from __future__ import annotations

import argparse
import sys

from mcp_atendimento.banco import BANCOS_PERMITIDOS, BancoIndisponivelError, criar_bancos
from mcp_atendimento.config import ConfigError, ambiente


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bancos", nargs="+", choices=BANCOS_PERMITIDOS, default=BANCOS_PERMITIDOS)
    args = parser.parse_args()
    try:
        criar_bancos(ambiente(), tuple(args.bancos))
    except (BancoIndisponivelError, ConfigError) as erro:
        print(f"Erro: {erro}", file=sys.stderr)
        return 1
    print("Pronto.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
