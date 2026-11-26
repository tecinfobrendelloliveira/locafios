#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "$0")"
mkdir -p backups
stamp="$(date +%Y%m%d-%H%M%S)"
file="backups/locafios-${stamp}.dump"
docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' > "$file"
chmod 600 "$file"
find backups -type f -name 'locafios-*.dump' -mtime +14 -delete
printf 'Backup criado: %s\n' "$file"
