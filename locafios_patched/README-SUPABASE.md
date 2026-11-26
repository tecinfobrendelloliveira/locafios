# LocaFios — Netlify + Supabase Free (ambiente de testes)


## Projeto Supabase informado

O projeto já está identificado nas variáveis `SUPABASE_URL` e `SUPABASE_PUBLISHABLE_KEY` do arquivo `.env.netlify.example`. A API atual do LocaFios conecta ao PostgreSQL pelo driver `pg`; por isso, a Publishable Key não substitui a senha do banco nem a `DATABASE_URL`. No painel Supabase, use a connection string enviada para **Transaction pooler** (host `aws-0-us-west-2.pooler.supabase.com`, porta `6543`). O modelo já está preenchido em `.env.netlify.example`. Substitua `SENHA_URL_ENCODED` pela senha do banco codificada para URL (por exemplo, `@` vira `%40`). Cadastre `DATABASE_URL`, `DB_SSL`, `DB_POOL_MAX`, `TENANT_ID`, `SESSION_SECRET` e `CERT_ENCRYPTION_KEY` nas variáveis de ambiente do Netlify. Não coloque a senha do banco nem chaves secret/service_role no frontend.


Esta versão publica a interface na hospedagem estática do Netlify, executa a API Express em Netlify Functions e utiliza o PostgreSQL do Supabase Free. Não exige VPS para o teste inicial.

## Arquitetura

- **Netlify (frontend):** publica `public/`.
- **Netlify Functions (backend):** executa as rotas `/api/*` por meio de uma Function Node.js.
- **Supabase Free:** PostgreSQL; o backend conecta diretamente ao banco usando `DATABASE_URL`.
- **mTLS NFS-e:** o backend mantém a rotina Node.js de certificado A1, mas a emissão fiscal ainda não está concluída; veja a seção 7.

## 1. Preparar o Supabase

1. Crie um projeto no plano Free em https://supabase.com/.
2. Abra **Connect** e selecione **Transaction pooler**. Para este projeto, use a porta `6543` e o usuário `postgres.qtxuouyyqngsmnvqsqyh`, conforme a connection string fornecida.
3. No **SQL Editor**, execute integralmente `schema.sql` deste pacote.
4. Não exponha as tabelas ao público e não coloque senha de banco nem `service_role` no frontend. A aplicação usa conexão PostgreSQL privada a partir da Function.

## 2. Publicar no Netlify

1. Extraia o ZIP e envie a pasta `locafios-hostinger` para um repositório Git privado (GitHub, GitLab ou Bitbucket). Não envie arquivos `.env` nem certificados.
2. No Netlify, escolha **Add new site** > **Import an existing project** e conecte o repositório.
3. Configure a **Base directory** como `locafios-hostinger` se o repositório contiver a pasta externa do ZIP. Se enviar somente o conteúdo dessa pasta para a raiz do repositório, deixe a Base directory vazia.
4. Build command: `npm install`.
5. Publish directory: `public`.
6. Deploy. O arquivo `netlify.toml` já define a pasta de Functions, Node 22 e o redirecionamento `/api/*`.

## 3. Configurar variáveis no Netlify

Em **Site configuration > Environment variables**, cadastre os valores de `.env.netlify.example` individualmente. Não faça upload desse arquivo com valores reais.

Obrigatórias:

- `DATABASE_URL`: URI Transaction Pooler do Supabase (porta 6543); codifique caracteres especiais da senha para URL.
- `DB_SSL`: `true`.
- `DB_POOL_MAX`: `1` (limita conexões por instância serverless).
- `TENANT_ID`: UUID estável; não altere depois de começar a cadastrar dados.
- `SESSION_SECRET`: segredo aleatório forte, com pelo menos 32 caracteres.
- `CERT_ENCRYPTION_KEY`: chave Base64 que decodifique para exatamente 32 bytes. Guarde uma cópia segura; perdê-la impede decifrar certificados A1 já cadastrados.
- `ADMIN_USERNAME`, `ADMIN_PASSWORD`, `ADMIN_NAME`: credenciais iniciais do administrador.
- `NODE_ENV`: `production`.
- `NFSE_PRODUCTION_ENABLED`: `false` durante os testes.

Após salvar as variáveis, faça um novo deploy para que as Functions recebam a configuração.

## 4. Testar

- Abra o endereço `*.netlify.app` do site.
- Teste login, cadastro e edição com dados fictícios.
- Acesse `https://SEU-SITE.netlify.app/api/health`; o resultado esperado, com o banco acessível, é `{"ok":true,"database":"connected"}`.
- As sessões são armazenadas na tabela `locafios.user_sessions` no Supabase.

## 5. Domínio locafios.com.br

Depois de validar o site no endereço `*.netlify.app`, adicione `locafios.com.br` em **Domain management** no Netlify e siga exatamente os registros DNS informados pelo painel. Como o domínio está no Registro.br, os apontamentos serão configurados lá. Não altere o DNS antes de o Netlify confirmar os valores necessários.

## 6. Limites do teste gratuito

Netlify Functions e Supabase Free têm cotas e limites próprios, sujeitos a mudanças. Functions são ambientes serverless e podem iniciar a frio; o pool PostgreSQL foi reduzido para duas conexões por instância. O Supabase Free pode pausar projetos inativos e não substitui backups. Verifique os limites atuais nos painéis antes de usar com clientes reais.

A Function não deve ser tratada como servidor Express permanente. Rotinas demoradas, tarefas em segundo plano e processamento fiscal com prazos longos podem exigir uma VPS ou outro serviço de backend posteriormente.

## 7. NFS-e e mTLS — importante

O certificado A1 é armazenado cifrado no banco e a chamada HTTPS com certificado cliente é executada no backend Node.js, nunca no navegador. Entretanto:

- Mantenha `NFSE_PRODUCTION_ENABLED=false`.
- A geração/assinatura/validação do XML DPS conforme os XSD oficiais ainda não foi implementada/validada neste projeto.
- O endpoint atual bloqueia a emissão antes de afirmar que uma nota foi emitida. Portanto, esta versão serve para testar a aplicação e a conexão, não para emitir NFS-e real.
- Os limites de duração das Functions podem ser inadequados para operações fiscais demoradas; valide isso antes de qualquer homologação real. Se necessário, mova somente a API fiscal para uma VPS posteriormente.

## 8. Migração futura para Hostinger

O banco permanece PostgreSQL. No futuro, será possível migrar com `pg_dump`/`pg_restore`, preservando `TENANT_ID` e `CERT_ENCRYPTION_KEY`. A interface pode continuar no Netlify, ou frontend e backend podem ser movidos para a VPS. Faça backup e teste a restauração antes de trocar a conexão.

## 9. Execução local opcional

O mesmo backend ainda pode ser executado localmente com Node.js 22:

```bash
cp .env.supabase.example .env
npm install
npm start
```

No Windows PowerShell, use `Copy-Item .env.supabase.example .env`. A execução local serve para depuração; o deploy online usa Netlify Functions.
