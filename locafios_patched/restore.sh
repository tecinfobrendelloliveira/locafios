#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "$0")"
if [[ $# -ne 1 || ! -f "$1" ]]; then
  echo "Uso: ./restore.sh backups/locafios-AAAAMMDD-HHMMSS.dump" >&2
  exit 2
fi
echo "ATENÇÃO: a restauração substitui os dados atuais do banco LocaFios."
read -r -p "Digite RESTAURAR para continuar: " confirm
[[ "$confirm" == "RESTAURAR" ]] || { echo "Cancelado."; exit 1; }
docker compose stop app
docker compose exec -T db sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --clean --if-exists --no-owner' < "$1"
docker compose start app
echo "Restauração concluída. Confira o sistema e os dados antes de liberar os usuários."
