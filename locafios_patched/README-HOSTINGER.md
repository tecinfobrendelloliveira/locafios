# LocaFios — implantação econômica em VPS (Hostinger ou outro provedor)

Este pacote substitui a implantação Google Cloud por Docker Compose em um VPS. O PostgreSQL 16 fica no mesmo servidor que o backend Node.js. O Caddy termina HTTPS e obtém/renova automaticamente o certificado TLS público do domínio. A conexão mTLS com a SEFIN Nacional é feita pelo backend Node.js usando o certificado A1 armazenado cifrado no PostgreSQL; ela é independente do HTTPS do site.

## O que foi preservado

- `server.js`, `public/index.html`, `schema.sql` e `package.json` do pacote original.
- PostgreSQL 16, extensões `pgcrypto` e `citext`, schema `locafios` e sessões PostgreSQL.
- Backend Node.js 22 e endpoint de integração NFS-e existente.
- Certificado PFX e senha cifrados pelo backend com AES-256-GCM.

## Requisitos do VPS

- Ubuntu Server 24.04 LTS (ou distribuição Linux compatível com Docker Engine).
- Para começar: 2 vCPU e 8 GB RAM; 100 GB NVMe é uma configuração confortável, não uma garantia de capacidade.
- IP público fixo e domínio próprio.
- DNS: registro A do domínio apontando para o IP do VPS. Se criar AAAA, ele também precisa apontar para IPv6 funcional.
- Firewall do provedor e do sistema: liberar TCP 22 (idealmente restrito ao IP administrativo), TCP 80 e TCP 443. NÃO liberar 5432 nem 8080 publicamente.

## 1. Instalar Docker no Ubuntu

Use o repositório oficial do Docker Engine: https://docs.docker.com/engine/install/ubuntu/ . Instale Docker Engine, CLI, containerd, Buildx e o plugin Docker Compose. Verifique:

```bash
docker --version
docker compose version
```

## 2. Enviar e preparar o projeto

Envie o ZIP para o VPS e execute:

```bash
unzip locafios-hostinger.zip
cd locafios-hostinger
cp .env.example .env
nano .env
```

Preencha domínio, e-mail, senhas, CNPJ e segredos. Gere valores fortes no terminal:

```bash
openssl rand -hex 32       # SESSION_SECRET
openssl rand -base64 32    # CERT_ENCRYPTION_KEY
openssl rand -hex 32       # DB_PASSWORD
openssl rand -hex 32       # DB_ADMIN_PASSWORD
python3 -c 'import uuid; print(uuid.uuid4())'  # TENANT_ID
```

O `TENANT_ID` deve ser um UUID válido. Use senhas hexadecimais para evitar problemas de interpretação de caracteres especiais no arquivo `.env`. Depois que o banco for criado, NÃO troque `TENANT_ID`, `CERT_ENCRYPTION_KEY`, `DB_PASSWORD` ou `SESSION_SECRET` sem planejar migração/rotação. A perda da `CERT_ENCRYPTION_KEY` impede decifrar os certificados A1 já armazenados.

Proteja o arquivo:

```bash
chmod 600 .env
```

## 3. Apontar DNS e iniciar

Antes de iniciar, configure o registro DNS A do domínio para o IP do VPS e aguarde a propagação. Confirme que as portas 80 e 443 chegam ao servidor.

```bash
docker compose config
docker compose up -d --build
docker compose ps
docker compose logs -f app caddy
```

O PostgreSQL executa `schema.sql` automaticamente somente na primeira criação do volume de dados. O Caddy solicitará o certificado HTTPS quando o DNS e as portas estiverem corretos. Acesse `https://SEU_DOMINIO`.

Verifique a saúde:

```bash
curl -fsS https://SEU_DOMINIO/api/health
```

## 4. Banco de dados e migrações

- O banco é inicializado a partir de `schema.sql` quando o volume `postgres_data` está vazio.
- Em reinicializações, o volume preserva os dados e o script SQL não é executado novamente.
- Para aplicar alterações futuras de schema, faça backup antes e aplique migrações SQL revisadas manualmente.
- O banco não publica a porta 5432 na internet. A aplicação acessa o serviço `db` pela rede interna Docker.

## 5. Backup e restauração

Crie um backup manual:

```bash
./backup.sh
```

O script mantém backups locais por 14 dias. Isso NÃO é backup externo: copie diariamente a pasta `backups/` para outro provedor/local seguro, criptografando-a em trânsito e em repouso. Um backup guardado no mesmo VPS não protege contra perda total do servidor.

Para restaurar, escolha um arquivo conhecido e execute:

```bash
./restore.sh backups/locafios-AAAAMMDD-HHMMSS.dump
```

A restauração substitui os dados atuais. Teste periodicamente a restauração em ambiente separado.

Para agendar backup local diário às 02:30 com cron (e depois sincronizar a pasta para armazenamento externo):

```cron
30 2 * * * cd /CAMINHO/locafios-hostinger && ./backup.sh >> backups/cron.log 2>&1
```

## 6. mTLS e NFS-e

O backend existente cria um `https.Agent` com `pfx`, `passphrase` e TLS 1.2. O certificado A1 é enviado à aplicação e armazenado cifrado no PostgreSQL. Não coloque PFX, senha do PFX ou chave de cifragem no repositório, em imagens Docker, no HTML ou em mensagens.

- O HTTPS do domínio protege navegador ↔ Caddy ↔ aplicação.
- O mTLS fiscal protege a conexão backend ↔ endpoint SEFIN e usa o certificado A1 do contribuinte.
- O PostgreSQL não precisa oferecer mTLS para essa integração específica.
- Mantenha `NFSE_PRODUCTION_ENABLED=false` até completar testes oficiais e validação fiscal.

**Limitação funcional identificada no próprio pacote original:** a documentação do projeto informa que a geração, assinatura e validação do XML DPS conforme os XSD vigentes ainda não estão concluídas. O endpoint de emissão está preparado para mTLS/ambientes, mas bloqueia a emissão até essa implementação. Portanto, esta entrega prepara a infraestrutura, não certifica nem conclui a emissão de NFS-e.

Consulte a documentação oficial atual antes de implementar o DPS: https://www.gov.br/nfse/pt-br/biblioteca/documentacao-tecnica/documentacao-atual e https://www.gov.br/nfse/pt-br/biblioteca/documentacao-tecnica/apis-prod-restrita-e-producao .

## 7. Segurança operacional

- Use senha exclusiva e forte no administrador inicial; altere credenciais padrão.
- Restrinja SSH por chave e IP, desative login root por senha e mantenha Ubuntu/Docker atualizados.
- Não exponha PostgreSQL (5432) nem Node (8080) publicamente.
- Ative MFA no painel do provedor e proteja a conta DNS.
- Monitore espaço em disco, RAM, CPU, logs e validade dos backups.
- Guarde fora do VPS cópias cifradas do backup do banco e da `CERT_ENCRYPTION_KEY`.
- Configure alertas de indisponibilidade e teste o procedimento de recuperação.
- O script de backup protege apenas o banco. Inclua `.env` e segredos num cofre seguro separado, nunca em backup público ou repositório.

## 8. Atualizar a aplicação

Faça uma cópia de segurança antes de atualizar. Envie os arquivos alterados e execute:

```bash
./backup.sh
docker compose up -d --build
docker compose logs --tail=100 app
```

Não execute `docker compose down -v`: a opção `-v` apaga volumes e pode destruir o banco de dados.

## 9. Migração dos dados existentes

Se o sistema anterior tiver dados no navegador, use o recurso Backup do próprio sistema para exportar JSON e importe no sistema novo conforme o fluxo administrativo disponível. Faça primeiro em ambiente de teste e confira clientes, produtos, pedidos, pagamentos, anexos e contas. O JSON pode conter dados pessoais; mantenha-o cifrado e elimine cópias temporárias após validação.

## 10. Limitações do sistema original que permanecem

O README original registra que parte dos módulos ainda usa snapshot JSONB de compatibilidade e que a migração de todos os CRUDs para operações relacionais transacionais não está concluída. Também registra pendências nos fluxos do portal público. A infraestrutura VPS não resolve essas pendências de aplicação. Antes de abrir a clientes reais, faça revisão funcional, de autorização, concorrência, privacidade e testes de carga com 30–50 sessões simultâneas.
