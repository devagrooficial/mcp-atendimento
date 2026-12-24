#!/bin/sh
# Sem banco configurado, o conector ainda precisa iniciar para mostrar as ferramentas que tem.
# O que faltar ganha um valor descartável, criado agora e nunca gravado nem mostrado.
# Com banco configurado (PGHOST), nada é inventado: variável que falta continua sendo erro.
set -eu
if [ -z "${PGHOST:-}" ]; then
    echo "Sem PGHOST: modo de apresentação. As ferramentas aparecem, mas não há dados para responder." >&2
    export PGHOST=127.0.0.1
    for nome in REGISTRO AUTH RELATORIO CONFIG CONVERSAS NUMEROS; do
        export "MCP_${nome}_SENHA=$(python -c 'import secrets; print(secrets.token_urlsafe(24))')"
    done
    for nome in TOTP LIGACAO CONTATOS; do
        export "MCP_CHAVE_${nome}=$(python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')"
    done
fi
exec mcp-atendimento "$@"
