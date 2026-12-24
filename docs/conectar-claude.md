# Como conectar o Claude

O conector roda só neste computador, com dados fictícios. O clique em "Autenticar" dentro do Claude Code **ainda não foi conferido** neste projeto; o login foi testado com o cliente do SDK `mcp`.

## Com login

A pessoa precisa estar [cadastrada](cadastrar-pessoa.md), com o código do celular ligado.

1. Ligue o servidor: `uv run mcp-atendimento --transporte http`
2. Em outro terminal: `claude mcp add --transport http mcp-atendimento http://127.0.0.1:8768/mcp`
3. No Claude Code, digite `/mcp`, escolha `mcp-atendimento` e autentique. O navegador abre a tela de login.
4. Entre com e-mail, senha e código. Confira o que o aplicativo vai ver e clique em **Autorizar**.
5. Pergunte: *"Quanto vendi este mês, comparado com o mês passado?"*

Se aparecer que nenhum WhatsApp está ligado, o dono precisa fazer a ligação no painel.

## Sem login (só desenvolvimento)

`claude mcp add mcp-atendimento -- uv --directory <pasta do projeto> run mcp-atendimento`

Usa a pessoa e o papel do `.env` (`MCP_USUARIO_DEV` e `MCP_PAPEL_DEV`).

## Remover

`claude mcp remove mcp-atendimento`
