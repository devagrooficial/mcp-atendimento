# mcp-atendimento

O gestor pergunta ao Claude como está o atendimento no WhatsApp da empresa e recebe números: quem espera resposta, quanto tempo demora e quando o movimento aumenta. **Só leitura, sem texto de conversa.** Produto da SyS Almeida para o marketplace de MCP.

## Situação (2026-12-24)

| Parte | Situação |
|---|---|
| 5 ferramentas, painel do dono, recebimento assinado, prazo de guarda, apagar contato | Pronto e testado neste Mac |
| WhatsApp fictício (conversas inventadas) | Pronto. Só funciona em `localhost` |
| WhatsApp de verdade | Programado pela documentação da Meta. **Falta conferir com uma conta real**: [docs/ligar-whatsapp.md](docs/ligar-whatsapp.md) |
| Regras da Meta | **Falta parecer de advogado** (cláusulas 4.1 e 4.7) antes de vender ou ligar um cliente |
| Servidor na internet | Não feito. A Meta só chama endereço https público |
| Conversa com o Claude de verdade | Não conferida. Os testes usam o cliente do SDK `mcp` |

## Ferramentas

| Ferramenta | Responde | Quem vê |
|---|---|---|
| `conversas_pendentes` | Quantos esperam e há quanto tempo | todos (leitor sem a lista) |
| `resumo_do_periodo` | Conversas e mensagens, comparadas com antes | dono, gestor, leitor |
| `tempo_de_resposta` | Mediana, maior e por faixa | dono, gestor, leitor |
| `movimento_por_horario` | Horas e dias com mais mensagens | dono, gestor, leitor |
| `regras_da_empresa` | O que o dono escreveu sobre como ler os números | todos |

Na lista, cada cliente é um marcador (`Cliente 12`). Nome e telefone só aparecem no painel, para o dono. Se falta um dado, a resposta diz isso; nunca estima.

**O que não faz:** enviar mensagem, mostrar conversa, dizer qual atendente respondeu (a Meta não informa) nem buscar conversa antiga (a Meta não oferece).

## Instalar

Precisa de [uv](https://docs.astral.sh/uv/) e Postgres local.

1. `uv sync`
2. Copie `.env.example` para `.env` e preencha. O arquivo explica cada item. Para a demonstração: `MCP_LIGACAO_FICTICIA=1`.
3. `uv run python scripts/criar_banco.py`
4. Crie o primeiro dono: [docs/cadastrar-pessoa.md](docs/cadastrar-pessoa.md)
5. `uv run mcp-atendimento --transporte http` e abra `http://127.0.0.1:8768/painel`
6. No painel, em **Ligação com o WhatsApp**, ligue o fictício com o número `100000000000001` e uma chave que comece com `FICTICIA-`
7. Encha com conversas inventadas: `MCP_SEGREDO_DEMO=FICTICIA-... uv run python scripts/conversas_ficticias.py`
8. Conecte o Claude: [docs/conectar-claude.md](docs/conectar-claude.md)

## Docker

```
docker build -t mcp-atendimento .
docker run -i --rm mcp-atendimento
```

Sem banco, ele abre em **modo de apresentação**: mostra as cinco ferramentas, mas nenhuma tem dados para responder. Com banco, passe as variáveis do `.env.example` com `--env-file` e um `PGHOST` que o contêiner alcance; se faltar alguma obrigatória, ele não inicia.

A imagem fala por stdio, sem login: quem consegue rodá-la usa o papel de `MCP_PAPEL_DEV`. O painel e o modo http seguem só em `127.0.0.1` e não são alcançados de fora do contêiner.

## Como protege

- **Texto da conversa**: descartado na chegada. Não há coluna no banco para ele.
- **Contato**: nome e telefone cifrados; identificadores da Meta viram código (HMAC). As chaves ficam só no `.env`.
- **Claude**: as ferramentas usam uma role do banco (`atend_numeros`) que não enxerga nome nem telefone, nem cifrados.
- **Recebimento**: só entra aviso com a assinatura da Meta. Recusas ficam no registro de segurança.
- **Prazo de guarda**: 90 dias, ajustável de 1 a 365. A leitura já ignora o que venceu e a limpeza apaga a cada hora, enquanto o conector estiver ligado. Trocar `MCP_SISTEMA` deixa os dados antigos sem limpeza: apague-os antes.
- **Apagar contato**: no painel, com o código do celular do dono. Fica só um código da pessoa por 31 dias, para um aviso antigo da Meta não trazê-la de volta.
- **Credencial**: conferida na Meta antes de guardar. O token não é guardado; a chave secreta do app fica cifrada. Nada volta para nenhuma tela ou log.
- **Registro**: pessoa, ferramenta e período. Nunca números nem contato.

## Dia a dia

| Quero | Comando |
|---|---|
| Rodar todos os testes (6 partes) | `uv run python scripts/testar.py` |
| Lint e tipos | `uv run ruff check . && uv run mypy` |
| Exportar o registro | `uv run python -m mcp_atendimento log exportar --de 2026-12-01 --ate 2026-12-31` |
| Resumo de uso | `uv run python -m mcp_atendimento log resumo` |
| Ataques barrados e bloqueios | `uv run python -m mcp_atendimento log seguranca` e `log bloqueios` |
| Saber se está de pé | `/saude` (vivo) e `/pronto` (banco respondendo) |

Decisões do projeto: memória, em `projetos/mcp-atendimento/`.
