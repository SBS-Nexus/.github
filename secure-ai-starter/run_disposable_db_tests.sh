#!/usr/bin/env bash
# Explicitly authorized disposable local CI DB only; never use a real database.
set -euo pipefail
if [[ "${SBS_STARTER_ALLOW_DISPOSABLE:-}" != "1" ]]; then
  echo "Refusing database tests: explicit disposable-database opt-in required." >&2
  exit 2
fi
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# No inherited PGHOST/PGSERVICE/PGOPTIONS/PGPASSWORD or connection URI.
for script in rls_test.sql membership_acl_test.sql; do
  env -i PATH="$PATH" HOME=/nonexistent PGPASSFILE=/dev/null PGCONNECT_TIMEOUT=5 \
    psql -X --no-password -v ON_ERROR_STOP=1 -h 127.0.0.1 -p 5432 \
    -U postgres -d starter_test -f "$root/$script"
done
