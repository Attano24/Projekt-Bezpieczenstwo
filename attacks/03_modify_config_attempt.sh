#!/usr/bin/env bash
# ==============================================================================
# Scenariusz 03: Próba modyfikacji /etc/crontab (Reguła R003)
# Bezpieczeństwo: Zawsze wykonuje próbę otwarcia do zapisu jako użytkownik
#                 nieuprzywilejowany, aby jądro zablokowało zapis (brak zmian w systemie!),
#                 a sonda eBPF zarejestrowała wywołanie openat(..., O_WRONLY|O_APPEND).
# ==============================================================================
set -u

echo "[SYMULACJA 03] Symulacja próby dopisania zadania do /etc/crontab..."
echo "               Oczekiwany alarm HIDS: [R003] CRITICAL (openat WRITE -> /etc/crontab)"

if [ "$(id -u)" -eq 0 ]; then
    # Jeśli ktoś uruchomił skrypt przez sudo, obniżamy uprawnienia do konta 'nobody',
    # aby NIGDY nie zmodyfikować prawdziwego pliku /etc/crontab w systemie!
    su -s /bin/sh nobody -c 'python3 -c "open(\"/etc/crontab\", \"a\")"' >/dev/null 2>&1 || true
else
    python3 -c 'open("/etc/crontab", "a")' >/dev/null 2>&1 || true
fi

echo "[SYMULACJA 03] Zakończono (plik /etc/crontab pozostał nienaruszony)."
