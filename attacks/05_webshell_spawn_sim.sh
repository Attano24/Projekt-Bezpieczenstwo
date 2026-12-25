#!/usr/bin/env bash
# ==============================================================================
# Scenariusz 05: Symulacja Web Shella — proces 'php-fpm' uruchamiający 'whoami'
# Oczekiwany alarm: [R005] CRITICAL (pcomm=php-fpm -> comm=whoami)
# Bezpieczeństwo: Tworzy tymczasowe dowiązanie symboliczne w katalogu domowym
#                 i natychmiast je usuwa po wykonaniu polecenia 'whoami'.
# ==============================================================================
set -eu

SIM_DIR="${HOME:-/root}/.cache/hids_webshell_sim"
mkdir -p "$SIM_DIR"
trap 'rm -rf "$SIM_DIR"' EXIT

ln -sf /bin/sh "$SIM_DIR/php-fpm"

echo "[SYMULACJA 05] Symulacja uruchomienia narzędzia 'whoami' przez proces usługi 'php-fpm'..."
echo "               Oczekiwany alarm HIDS: [R005] CRITICAL (Web Shell / RCE)"

# Dodatkowe '; true' wymusza w powłoce utworzenie procesu potomnego (fork + execve),
# dzięki czemu w jądrze Linux pole real_parent->comm (pcomm) ma wartość 'php-fpm'.
"$SIM_DIR/php-fpm" -c "/usr/bin/whoami; true" >/dev/null

echo "[SYMULACJA 05] Zakończono."
