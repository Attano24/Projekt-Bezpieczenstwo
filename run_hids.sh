#!/usr/bin/env bash
# ==============================================================================
# Skrypt uruchamiający prototyp HIDS (potok: collector.py | analyzer.py)
# Użycie:
#   sudo ./run_hids.sh          -> monitorowanie jądra Linux na żywo (eBPF)
#   ./run_hids.sh --demo        -> odtworzenie przykładowej telemetrii z pliku
# ==============================================================================
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
mkdir -p "$ROOT_DIR/logs"

if [[ "${1:-}" == "--demo" ]]; then
    echo "[HIDS] Uruchamianie w trybie demonstracyjnym (--replay tests/sample_telemetry.jsonl)..."
    python3 "$ROOT_DIR/src/collector.py" \
        --replay "$ROOT_DIR/tests/sample_telemetry.jsonl" \
        --replay-delay-ms 80 \
    | python3 "$ROOT_DIR/src/analyzer.py" \
        --rules "$ROOT_DIR/config/rules.yaml" \
        --log "$ROOT_DIR/logs/alerts_demo.jsonl"
    exit 0
fi

if [[ "$(id -u)" -ne 0 ]]; then
    echo "[BŁĄD] Monitorowanie eBPF na żywo wymaga uprawnień administratora." >&2
    echo "       Uruchom: sudo ./run_hids.sh   (lub użyj: ./run_hids.sh --demo)" >&2
    exit 1
fi

echo "[HIDS] Uruchamianie monitora eBPF na żywo..."
echo "[HIDS] Logi alarmów zapisywane są do: $ROOT_DIR/logs/alerts.jsonl"

python3 "$ROOT_DIR/src/collector.py" \
    --ignore-pid "$$" \
    --output "$ROOT_DIR/logs/telemetry_raw.jsonl" \
    "$@" \
| python3 "$ROOT_DIR/src/analyzer.py" \
    --rules "$ROOT_DIR/config/rules.yaml" \
    --log "$ROOT_DIR/logs/alerts.jsonl"
