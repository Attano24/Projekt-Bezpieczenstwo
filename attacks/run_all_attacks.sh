#!/usr/bin/env bash
# ==============================================================================
# Skrypt zbiorczy uruchamiający wszystkie 7 bezpiecznych scenariuszy testowych
# Uwaga: Uruchamiaj w drugim terminalu maszyny wirtualnej Ubuntu 24.04, gdy
#        w pierwszym terminalu działa monitor: sudo ./run_hids.sh
# ==============================================================================
set -eu

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "=============================================================================="
echo " URUCHAMIANIE ZESTAWU SYMULOWANYCH ATAKÓW DLA TESTU HIDS (eBPF)"
echo "=============================================================================="

for script in \
    "01_read_shadow.sh" \
    "02_ssh_keys_theft.sh" \
    "03_modify_config_attempt.sh" \
    "04_reverse_shell_sim.sh" \
    "05_webshell_spawn_sim.sh" \
    "06_suid_and_setuid_sim.sh" \
    "07_tmp_dropper_sim.sh"
do
    echo ""
    bash "$SCRIPT_DIR/$script"
    sleep 0.6
done

echo ""
echo "=============================================================================="
echo " WSZYSTKIE SCENARIUSZE ZAKOŃCZONE — SPRAWDŹ TERMINAL MONITORA ORAZ logs/alerts.jsonl"
echo "=============================================================================="
