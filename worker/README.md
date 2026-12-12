# Integração YouTube — Organizador de Canais

Este Worker é o backend privado do painel. O GitHub Pages continua hospedando a interface; o Worker realiza o OAuth e consulta a YouTube Data API.

## Antes de começar

- Configure o Worker em uma conta Cloudflare, respeitando os requisitos de idade e com ajuda de um responsável quando necessário.
- Crie um namespace KV e vincule-o ao Worker com o nome `TOKENS`.
- Crie credenciais OAuth de aplicativo Web no Google Cloud e ative YouTube Data API v3.
- Não publique Client Secret, chave de criptografia nem tokens no GitHub.

## Variáveis e segredos do Worker

Variáveis (não secretas):
- `APP_ORIGIN`: URL pública exata do GitHub Pages, por exemplo `https://vniciusmd.github.io` (sem o caminho do repositório).

Secrets:
- `GOOGLE_CLIENT_ID`: Client ID do OAuth.
- `GOOGLE_CLIENT_SECRET`: Client Secret do OAuth.
- `TOKEN_ENCRYPTION_KEY`: 32 bytes aleatórios codificados em Base64. Gere localmente; não envie para ninguém.

## URI de redirecionamento OAuth

Depois de publicar o Worker, use exatamente:
`https://SEU-WORKER.workers.dev/oauth/callback`

Adicione essa URI em Google Cloud > APIs e serviços > Credenciais > seu ID do cliente OAuth > URIs de redirecionamento autorizados.

## Rotas

- `GET /health`: teste simples.
- `GET /auth/youtube`: inicia autorização Google.
- `GET /oauth/callback`: recebe retorno OAuth, valida state e guarda tokens criptografados no KV.
- `GET /api/status`: informa se há tokens salvos.
- `GET /api/youtube/channel`: retorna nome, inscritos (se visíveis), visualizações e quantidade de vídeos.
- `POST /api/disconnect`: remove tokens salvos.

O Worker solicita somente o escopo `youtube.readonly`. Ele não recebe a senha Google. O token de atualização é armazenado criptografado no KV. Restrinja o acesso ao painel e não compartilhe o endereço do Worker com pessoas não autorizadas.

## Observações

- O app OAuth em modo de teste pode aceitar somente usuários de teste adicionados no Google Cloud.
- A exibição de inscritos pode ser aproximada/oculta conforme as configurações e regras do YouTube.
- A API tem cotas e não expõe todos os dados do YouTube Studio.
