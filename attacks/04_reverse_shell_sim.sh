#!/usr/bin/env bash
# ==============================================================================
# Scenariusz 04: Symulacja połączenia Reverse Shell na port 4444 z poziomu bash
# Oczekiwane alarmy: [R006] CRITICAL, [R009] HIGH oraz [R010] CRITICAL
# Bezpieczeństwo: Łączy się wyłącznie z lokalnym gniazdem 127.0.0.1:4444 w VM
#                 i przesyła nieszkodliwy tekst "HIDS_TEST_PING".
# ==============================================================================
set -u

echo "[SYMULACJA 04] Uruchamianie lokalnego gniazda testowego 127.0.0.1:4444 na 2 sekundy..."
echo "               Oczekiwane alarmy HIDS: [R006], [R009] oraz [R010]"

python3 -c '
import socket
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.settimeout(3.0)
srv.bind(("127.0.0.1", 4444))
srv.listen(1)
try:
    conn, _ = srv.accept()
    conn.recv(64)
    conn.close()
except Exception:
    pass
finally:
    srv.close()
' &
LISTENER_PID=$!
sleep 0.4

# Wywołanie powłoki bash korzystającej z wbudowanego /dev/tcp/127.0.0.1/4444
bash -c 'exec 3<>/dev/tcp/127.0.0.1/4444 && echo "HIDS_TEST_PING" >&3 && exec 3>&-' >/dev/null 2>&1 || true

wait "$LISTENER_PID" 2>/dev/null || true
echo "[SYMULACJA 04] Zakończono."
