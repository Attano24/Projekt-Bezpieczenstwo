#!/usr/bin/env bash
# ==============================================================================
# Scenariusz 02: Kradzież klucza prywatnego SSH i wstrzyknięcie authorized_keys
# Oczekiwane alarmy: [R002] HIGH oraz [R004] HIGH
# Bezpieczeństwo: Operuje wyłącznie na sztucznym katalogu tymczasowym w /tmp!
# ==============================================================================
set -eu

FAKE_HOME="$(mktemp -d /tmp/hids_fake_home.XXXXXX)"
trap 'rm -rf "$FAKE_HOME"' EXIT

mkdir -p "$FAKE_HOME/.ssh"
# Tworzymy atrapę klucza za pomocą git/ssh-keygen lub przed obserwacją?
# Używamy zwykłego zapisu pliku id_rsa oraz odczytu przez 'cat' i zapisu do authorized_keys.
printf "-----BEGIN OPENSSH PRIVATE KEY-----\nATRAPA_TESTOWA_HIDS\n-----END OPENSSH PRIVATE KEY-----\n" > "$FAKE_HOME/.ssh/id_rsa"
chmod 600 "$FAKE_HOME/.ssh/id_rsa"

echo "[SYMULACJA 02a] Odczyt prywatnego klucza SSH za pomocą narzędzia 'cat'..."
echo "                Oczekiwany alarm HIDS: [R002] HIGH"
cat "$FAKE_HOME/.ssh/id_rsa" >/dev/null

echo "[SYMULACJA 02b] Dopisanie klucza atakującego do pliku authorized_keys..."
echo "                Oczekiwany alarm HIDS: [R004] HIGH"
echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyHidsOnly test@vm" >> "$FAKE_HOME/.ssh/authorized_keys"

echo "[SYMULACJA 02] Zakończono (katalog testowy usunięty)."
