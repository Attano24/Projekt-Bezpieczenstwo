#!/usr/bin/env bash
# ==============================================================================
# Scenariusz 01: Próba nieautoryzowanego odczytu pliku /etc/shadow (Reguła R001)
# Środowisko:    Tylko odizolowana maszyna wirtualna (Ubuntu 24.04 VM)!
# Bezpieczeństwo: Skrypt NIE modyfikuje żadnych plików i nie ujawnia haseł.
# ==============================================================================
set -u

echo "[SYMULACJA 01] Próba otwarcia pliku /etc/shadow przez program 'head'..."
echo "               Oczekiwany alarm HIDS: [R001] CRITICAL (openat -> /etc/shadow)"

# Nawet bez uprawnień root wywołanie systemowe openat() trafia do jądra
# i zostaje przechwycone przez punkt tracepoint sys_enter_openat zanim jądro zwróci EACCES.
head -n 1 /etc/shadow >/dev/null 2>&1 || true

echo "[SYMULACJA 01] Zakończono."
