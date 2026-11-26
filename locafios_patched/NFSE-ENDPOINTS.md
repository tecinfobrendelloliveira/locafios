# Endpoints NFS-e configurados

| Ambiente do sistema | Nome oficial | Base URL usada no servidor |
|---|---|---|
| `test` | Produção Restrita (homologação) | `https://sefin.producaorestrita.nfse.gov.br/API/SefinNacional` |
| `prod` | Produção | `https://sefin.nfse.gov.br/SefinNacional` |

Método de emissão documentado no Manual do Contribuinte Emissor Público API: `POST /nfse`, com XML DPS. O backend acrescenta `/nfse` à base URL selecionada e usa mTLS com o certificado cadastrado.

A documentação oficial mantém Swagger por ambiente e pode atualizar versões, caminhos e leiautes. Consulte sempre a página de APIs e os XSD atuais antes de liberar emissão fiscal.

## Estado da implementação fiscal

A versão oficial publicada em 04/11/2026 lista o pacote `NFSe-ESQUEMAS_XSD-v1.01-20260209` e o Anexo I de leiautes/regras DPS/NFS-e correspondente. O pacote binário XSD não foi incorporado a esta entrega; por isso, o servidor não gera XML DPS nem valida XML de resposta e mantém a emissão bloqueada (sem nota fictícia). Antes de implementar o builder/assinador, também é necessário confirmar se a empresa emite pelo Emissor Nacional ou pelo sistema próprio municipal, além dos dados cadastrais e tributários do prestador.

Referências oficiais:
- https://www.gov.br/nfse/pt-br/biblioteca/documentacao-tecnica/documentacao-atual/documentacao-atual
- https://www.gov.br/nfse/pt-br/biblioteca/documentacao-tecnica/documentacao-atual/manual-contribuintes-emissor-publico-api-sistema-nacional-nfse.pdf
