# Ligar o WhatsApp de verdade

> Ainda não foi feito com uma conta real. Antes, peça o parecer do advogado sobre as cláusulas 4.1 e 4.7 dos [termos da Meta](https://www.facebook.com/legal/Meta-Terms-for-WhatsApp-Business-Platform).

## O que é preciso
- Conta do WhatsApp Business Platform e um app da empresa no painel da Meta, publicado.
- O conector num endereço `https` público.
- Token de usuário do sistema, usado só na hora de ligar, com a permissão `whatsapp_business_messaging`. Ela também permite enviar: a Meta não tem uma só de leitura. O conector não tem código de envio.

## Passos
1. No painel do conector, em **Ligação com o WhatsApp**, informe a identificação do número, o token e a chave secreta do app.
2. Na mesma tela, copie o endereço e o código de verificação para o painel da Meta, em Webhook.
3. Assine o campo `messages`.
4. Assine a conta do WhatsApp no app (`POST /{id-da-conta}/subscribed_apps`). O conector não faz isso.

## Para saber quem já foi respondido
O campo `messages` não traz o que a empresa envia pelo celular. Sem uma destas opções, as ferramentas dizem que falta dado:

| Opção | Serve para | Exige |
|---|---|---|
| `smb_message_echoes` | Quem responde pelo app WhatsApp Business | Número integrado por um parceiro da Meta |
| `standby` | Quem já usa outra plataforma de atendimento | Aceitar os termos da Meta para isso. Não confirmado no Brasil |
| Recibos de `messages` | Quem responde por API no mesmo app | Nada além do campo `messages` |

## Limites
- O endereço do webhook é aberto. No servidor, limite pedidos por minuto também no Caddy.
- Só entra mensagem recebida depois da ligação. Se o conector ficar fora do ar por mais de 7 dias, a Meta desiste e a mensagem se perde.
- Resposta automática do WhatsApp pode contar como resposta.
- Grupos não contam.

## O que conferir na primeira conta real
- A Meta recusa uma chave secreta trocada na hora de ligar (`appsecret_proof`).
- A assinatura bate com acentos e emojis no texto.
- Os recibos trazem `pricing.category` como a documentação diz.
- Um dia de atendimento bate com o que o celular mostra.

Fontes, lidas em 2026-12-23: [webhook](https://developers.facebook.com/documentation/business-messaging/whatsapp/webhooks/create-webhook-endpoint), [ecos](https://developers.facebook.com/documentation/business-messaging/whatsapp/webhooks/reference/smb_message_echoes), [standby](https://developers.facebook.com/documentation/business-messaging/whatsapp/webhooks/reference/standby), [recibos](https://developers.facebook.com/documentation/business-messaging/whatsapp/webhooks/reference/messages/status).
