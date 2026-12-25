#!/usr/bin/env bash
# ==============================================================================
# Scenariusz 06: Próba eskalacji uprawnień — nadanie bitu SUID oraz setuid(0)
# Oczekiwane alarmy: [R008] CRITICAL (chmod +s) oraz [R011] HIGH (setuid(0))
# Bezpieczeństwo: Operuje na pustym pliku tymczasowym i usuwa go po teście.
# ==============================================================================
set -u

TMP_BIN="$(mktemp /tmp/hids_suid_dummy.XXXXXX)"
trap 'rm -f "$TMP_BIN"' EXIT

echo "[SYMULACJA 06a] Nadawanie bitu SUID (chmod u+s) na pliku testowym $TMP_BIN..."
echo "                Oczekiwany alarm HIDS: [R008] CRITICAL"
chmod u+s "$TMP_BIN"

echo "[SYMULACJA 06b] Nieautoryzowane wywołanie setuid(0) z konta użytkownika..."
echo "                Oczekiwany alarm HIDS: [R011] HIGH"
if [ "$(id -u)" -eq 0 ]; then
    su -s /bin/sh nobody -c 'python3 -c "import os; os.setuid(0)"' >/dev/null 2>&1 || true
else
    python3 -c 'import os; os.setuid(0)' >/dev/null 2>&1 || true
fi

echo "[SYMULACJA 06] Zakończono."
