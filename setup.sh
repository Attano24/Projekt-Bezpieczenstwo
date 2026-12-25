#!/usr/bin/env bash
# ==============================================================================
# Skrypt przygotowujący środowisko uruchomieniowe w maszynie wirtualnej Ubuntu 24.04
# Przedmiot: Bezpieczeństwo w systemach operacyjnych i programowaniu systemów
# Temat 3:   Wykrywanie podejrzanych zachowań systemu za pomocą eBPF
# ==============================================================================
set -eu

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "[1/4] Aktualizacja listy pakietów APT..."
sudo apt update

echo "[2/4] Instalacja narzędzi eBPF/BCC, nagłówków jądra oraz PyYAML..."
sudo apt install -y \
    bpfcc-tools \
    python3-bpfcc \
    python3-yaml \
    "linux-headers-$(uname -r)"

echo "[3/4] Nadawanie uprawnień wykonywania skryptom projektu..."
chmod +x "$SCRIPT_DIR/run_hids.sh"
chmod +x "$SCRIPT_DIR/src/collector.py"
chmod +x "$SCRIPT_DIR/src/analyzer.py"
chmod +x "$SCRIPT_DIR/attacks/"*.sh

echo "[4/4] Weryfikacja dostępności modułu BCC w Pythonie 3..."
python3 -c "import bcc; print('[OK] Biblioteka python3-bpfcc działa poprawnie!')"

echo ""
echo "=============================================================================="
echo " Środowisko gotowe!"
echo " 1. Uruchom monitor w pierwszym terminalu:   sudo ./run_hids.sh"
echo " 2. Uruchom symulacje w drugim terminalu:    ./attacks/run_all_attacks.sh"
echo " 3. Tryb demonstracyjny (bez uprawnień sudo): ./run_hids.sh --demo"
echo "=============================================================================="
