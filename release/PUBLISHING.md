# ESPECTRO — publicar atualizações do canal v2

O canal legado manifest.json continua na versão 13. O novo launcher confia
somente na chave pública RSA3072 fixada em release/update-public-v2.pem para
versões >=14, e lê manifest-v2.json. A chave privada é um segredo criptografado
do ambiente GitHub Actions espectro-release, restrito à main; não peça a chave.

## Publicação autorizada
1. Prepare e teste o PCK de jogo no Godot 4.5.1. Não inclua dados de jogador,
   fontes privadas, credenciais ou chaves no repositório de distribuição.
2. Numere a nova versão acima da ativa e grave o arquivo imutável
   packs/Espectro-N.pck. Limite 80 MiB.
3. Calcule SHA-256 e tamanho em bytes. Grave publish-request.json com apenas
   version (inteiro), size (inteiro), sha256 (hexadecimal minúsculo).
4. Faça commit/push autorizado pelo dono na main. O workflow ESPECTRO -
   assinar e publicar atualização verifica o PCK, assina o manifesto, verifica
   novamente a assinatura e ativa manifest-v2.json. O legado não muda.
   A ação também pode ser disparada manualmente com operation=publish.
5. Confira o resultado do workflow, a autenticidade do manifesto e o SHA do
   download antes de anunciar a atualização. Se qualquer verificação falhar,
   o manifesto ativo permanece como estava.

O modo operation=validate_key apenas comprova que o segredo corresponde à
chave pública, sem publicar. Sem chave privada em chats, arquivos ou commits.
Não altere a chave pública, o segredo, as regras de ambiente ou o launcher
sem uma migração de chave autorizada e testada.
