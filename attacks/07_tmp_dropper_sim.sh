#!/usr/bin/env bash
# ==============================================================================
# Scenariusz 07: Uruchomienie skryptu ("droppera") z katalogu tymczasowego /tmp
# Oczekiwany alarm: [R007] HIGH (execve z /tmp/)
# Bezpieczeństwo: Plik wypisuje wyłącznie komunikat testowy i jest od razu usuwany.
# ==============================================================================
set -eu

DROPPER_PATH="/tmp/hids_test_dropper_$$.sh"
trap 'rm -f "$DROPPER_PATH"' EXIT

cat << 'EOF' > "$DROPPER_PATH"
#!/bin/sh
echo "Testowy ładunek demonstracyjny uruchomiony z /tmp" >/dev/null
EOF

chmod 755 "$DROPPER_PATH"

echo "[SYMULACJA 07] Uruchamianie pliku wykonywalnego z katalogu /tmp ($DROPPER_PATH)..."
echo "               Oczekiwany alarm HIDS: [R007] HIGH"
"$DROPPER_PATH"

echo "[SYMULACJA 07] Zakończono."
