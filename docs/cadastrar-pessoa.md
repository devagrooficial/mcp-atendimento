# Como cadastrar uma pessoa com código do celular (2FA)

Para entrar no conector (modo HTTP), a pessoa precisa de três coisas: **e-mail**, **senha** e o **código de 6 números do celular**. Há dois jeitos de cadastrar: pelo **painel do dono** (o mais simples) ou pelo **terminal**. Os exemplos usam só dados fictícios (`@exemplo.test`).

## Pelo painel do dono
Quem cadastra é o **dono**, em `http://127.0.0.1:8768/painel/pessoas` (quadro **Pessoas** do painel).

**1. Cadastrar.** Em "Cadastrar pessoa", preencha **nome**, **e-mail** e **papel**, digite o **seu** código do celular e clique em **Cadastrar e gerar o link**.

**2. Entregar o link.** Aparece um link que começa com `http://127.0.0.1:8768/acesso?t=`. Ele aparece **só nessa hora**: copie e mande para a pessoa por um canal seu de confiança. O conector não envia e-mail. O link vale **30 minutos** e **uma vez só**.

**3. A pessoa abre o link.** Ela cria a **própria senha** (12 a 128 caracteres; você nunca fica sabendo qual é), aponta a câmera do celular para o **QR code** no app de códigos, guarda os **8 códigos de recuperação** e digita o código de 6 números para confirmar. Aparece **Tudo pronto**.

- Na lista, a pessoa fica como **"Falta o primeiro acesso"** até terminar, e depois como **Ativa**.
- O link venceu, ou a pessoa errou o código 3 vezes? Gere outro em **Gerar link de nova senha**. O anterior deixa de valer.

#### Depois, na mesma tela
| Situação | O que fazer em Pessoas |
|---|---|
| Esqueceu a senha | **Gerar link de nova senha**. O link só vale junto com o código do celular dela (ou um código de recuperação). |
| Trocou ou perdeu o celular | **Refazer código do celular**. O link só vale junto com a senha atual dela; os códigos de recuperação antigos deixam de valer. |
| Saiu da empresa | **Desativar**. Os acessos dela caem na hora; ninguém é apagado. |
| Voltou | **Reativar**. Ela entra com a senha e o código que já tinha. |

Toda ação pede o **seu** código do celular. Cada código vale uma vez: se acabou de usar um, espere o próximo (30 segundos). Você não consegue desativar a si mesmo nem o último dono ativo.

**A pessoa troca a própria senha** em `http://127.0.0.1:8768/conta/senha`, com e-mail, senha atual, código do celular e a senha nova. Depois de trocar, os aplicativos conectados precisam entrar de novo.

## Pelo terminal
> É como se cria o **primeiro dono**, já que para entrar no painel é preciso ser dono. Quem cadastra é quem cuida da instalação, no computador onde o conector roda.

### Antes de começar
1. O banco precisa estar criado (README, passo 3) e o `.env` preenchido (README, passo 2). O cadastro usa `MCP_AUTH_SENHA` e `MCP_CHAVE_TOTP`.
2. Se faltar a chave do 2FA, o cadastro **para antes de criar a pessoa** e explica como gerar a chave.
3. A pessoa precisa de um app de códigos no celular (Google Authenticator, Microsoft Authenticator, 1Password, Authy...).

### Passo a passo
**1. Criar a pessoa.** Dentro da pasta do projeto:

```
uv run python -m mcp_atendimento usuario criar --email maria@exemplo.test --nome "Maria Fictícia" --papel dono
```

- `--papel` pode ser `dono`, `operacao`, `gestor` ou `leitor`. O papel decide o que a pessoa vê (README, "Ferramentas"). Na dúvida, comece pelo papel com menos acesso.
- `--sistema` é opcional; sem ele vale o `MCP_SISTEMA` do `.env`.
- O programa pede a **senha** duas vezes, **sem mostrar na tela** (de 12 a 128 caracteres).

**2. Anotar o que aparece (aparece uma vez só).** O programa mostra, nesta ordem:

```
Usuário criado: maria@exemplo.test (papel dono).

Código do celular (2FA). Mostrado UMA vez; não fica em nenhum arquivo de log.
  (aqui aparece o QR code, desenhado no terminal)
  Endereço: otpauth://totp/mcp-atendimento:maria%40exemplo.test?secret=<CHAVE>&issuer=mcp-atendimento
  Chave para digitar: <CHAVE>

Códigos de recuperação (cada um vale uma vez; guarde em lugar seguro):
  1. XXXXX-XXXXX
  ... (8 códigos)
```

(`<CHAVE>` e `XXXXX-XXXXX` são só o formato; na tela saem valores de verdade.)

- No app do celular, escolha adicionar conta e **aponte a câmera para o QR code** que aparece no terminal. Se não der, **digite a chave** (ou cole o endereço `otpauth://`, se o app aceitar).
- Guarde os **8 códigos de recuperação** em lugar seguro (gerenciador de senhas, por exemplo). Cada um vale **uma vez** e serve se a pessoa perder o celular.

**3. Confirmar.** O programa pergunta: *"Digite o código de 6 dígitos que o app mostra agora"*. Digite o que o app mostra. Se estiver certo, aparece **"2FA ligado. A pessoa já pode entrar com senha e código."**

- Errou o código? Você tem 3 tentativas. Confira a hora do celular.
- Se não confirmar, a pessoa fica criada **mas sem conseguir entrar** até você rodar o passo "Trocou de celular" abaixo.

**4. Conferir.**

```
uv run python -m mcp_atendimento usuario listar
```

A tabela mostra e-mail, papel, sistema, `ativo = sim` e `2fa = sim`. Senhas nunca aparecem.

### Depois
| Situação | O que fazer |
|---|---|
| Trocou de celular ou perdeu o 2FA | `uv run python -m mcp_atendimento usuario totp --email maria@exemplo.test` (gera 2FA novo e 8 códigos novos; os antigos deixam de valer e os logins abertos são derrubados) |
| Pessoa saiu da empresa | `uv run python -m mcp_atendimento usuario desativar --email maria@exemplo.test` (ninguém é apagado; os acessos dela caem na hora) |
| Esqueceu a senha | `uv run python -m mcp_atendimento usuario senha --email maria@exemplo.test` mostra um link de uso único (30 minutos) para ela criar uma senha nova. O link só vale com o código do celular dela, e o conector precisa estar ligado no modo HTTP. Não existe "esqueci minha senha" por e-mail. |
| Errou a senha ou o código várias vezes | O login trava por 15 minutos (5 falhas por e-mail). Espere; veja com `uv run python -m mcp_atendimento log bloqueios`. |

## Segurança
- A senha é guardada só como *hash* (argon2id). O segredo do celular fica **cifrado** com a chave `MCP_CHAVE_TOTP`, que vive no `.env` (fora do Git) e **deve ter uma cópia fora do computador**: sem ela, o 2FA de todos precisa ser refeito.
- Não mande senha, chave nem códigos de recuperação por e-mail ou chat.
- Nos exemplos use sempre e-mails fictícios como `@exemplo.test`.
