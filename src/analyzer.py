#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Moduł: analyzer.py
Opis:  Silnik reguł i analizator strumienia telemetrii dla systemu HIDS (Temat 3).
       Odczytuje zdarzenia JSONL ze standardowego wejścia (lub z pliku),
       dopasowuje je do reguł z pliku config/rules.yaml, eliminuje zduplikowane
       alarmy w krótkim oknie czasowym (deduplikacja) oraz zgłasza incydenty
       na konsoli i w pliku dziennika alarmów.

Brak zewnętrznych zależności:
  Jeśli w systemie zainstalowany jest pakiet PyYAML (python3-yaml), moduł używa go
  automatycznie. W przeciwnym razie korzysta z wbudowanego parsera podzbioru YAML,
  dzięki czemu działa bez dodatkowej instalacji pakietów pip.
"""

from __future__ import annotations

import argparse
import ast
import datetime as dt
import json
import os
import re
import signal
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional, TextIO

# Kody kolorów ANSI do czytelnego wyróżniania poziomów ważności na terminalu
ANSI_RESET = "\033[0m"
ANSI_BOLD = "\033[1m"
SEVERITY_COLORS = {
    "INFO": "\033[36m",         # Cyjan
    "LOW": "\033[32m",          # Zielony
    "MEDIUM": "\033[33m",       # Żółty
    "HIGH": "\033[91m",         # Jasnoczerwony
    "CRITICAL": "\033[41;97m",  # Białe litery na czerwonym tle
}
SEVERITY_RANK = {
    "INFO": 1,
    "LOW": 2,
    "MEDIUM": 3,
    "HIGH": 4,
    "CRITICAL": 5,
}


def _parse_yaml_scalar(raw: str) -> Any:
    """Konwertuje pojedynczą wartość skalarną lub listę inline z pliku YAML."""
    val = raw.strip()
    if not val:
        return ""
    if val in ("true", "True"):
        return True
    if val in ("false", "False"):
        return False
    if val in ("null", "None", "~"):
        return None
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        if val.startswith("'"):
            return val[1:-1].replace("''", "'")
        return ast.literal_eval(val)
    if val.startswith("[") and val.endswith("]"):
        return ast.literal_eval(val)
    try:
        return int(val)
    except ValueError:
        pass
    return val


def _strip_inline_comment(line: str) -> str:
    """Usuwa komentarz '#' na końcu linii, szanując cudzysłowy pojedyncze i podwójne."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def parse_simple_rules_yaml(text: str) -> dict[str, Any]:
    """
    Lekki, deterministyczny parser podzbioru YAML używanego w config/rules.yaml.
    Obsługuje główny klucz 'rules:', elementy listy reguł, zagnieżdżony słownik
    'conditions:' oraz listy wieloliniowe i inline.
    """
    rules: list[dict[str, Any]] = []
    current_rule: Optional[dict[str, Any]] = None
    in_conditions = False
    active_list_target: Optional[list[Any]] = None
    active_list_indent = -1

    for raw_line in text.splitlines():
        cleaned = _strip_inline_comment(raw_line)
        if not cleaned.strip():
            continue

        indent = len(cleaned) - len(cleaned.lstrip(" "))
        stripped = cleaned.strip()

        if stripped == "rules:":
            continue

        # Kontynuacja wieloliniowej listy "- element"
        if active_list_target is not None and indent >= active_list_indent and stripped.startswith("- "):
            item_str = stripped[2:].strip()
            if not (indent <= 4 and item_str.startswith("id:")):
                active_list_target.append(_parse_yaml_scalar(item_str))
                continue

        active_list_target = None
        active_list_indent = -1

        # Nowa reguła na liście: "- id: R001"
        if indent <= 4 and stripped.startswith("- "):
            current_rule = {"conditions": {}}
            rules.append(current_rule)
            in_conditions = False
            rest = stripped[2:].strip()
            if ":" in rest:
                key, val = rest.split(":", 1)
                current_rule[key.strip()] = _parse_yaml_scalar(val)
            continue

        if current_rule is None:
            continue

        if stripped == "conditions:":
            in_conditions = True
            continue

        if indent <= 4:
            in_conditions = False

        if ":" in stripped:
            key, val = stripped.split(":", 1)
            key = key.strip()
            val_stripped = val.strip()
            target_dict = current_rule["conditions"] if in_conditions else current_rule

            if val_stripped == "":
                new_list: list[Any] = []
                target_dict[key] = new_list
                active_list_target = new_list
                active_list_indent = indent + 2
            else:
                target_dict[key] = _parse_yaml_scalar(val_stripped)

    return {"rules": rules}


def load_rules_data(rules_path: str) -> dict[str, Any]:
    """Wczytuje strukturę reguł z pliku YAML lub JSON."""
    with open(rules_path, "r", encoding="utf-8") as fh:
        content = fh.read()

    if rules_path.lower().endswith(".json"):
        return json.loads(content)

    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load(content)
        if isinstance(loaded, dict):
            return loaded
    except ImportError:
        pass

    return parse_simple_rules_yaml(content)


@dataclass
class DetectionRule:
    """Reprezentacja pojedynczej reguły wykrywania podejrzanego zachowania."""

    rule_id: str
    name: str
    severity: str
    mitre: str
    description: str
    enabled: bool = True
    conditions: dict[str, Any] = field(default_factory=dict)
    compiled_cmdline_regex: list[re.Pattern[str]] = field(default_factory=list, init=False)
    compiled_filename_regex: list[re.Pattern[str]] = field(default_factory=list, init=False)

    def __post_init__(self) -> None:
        self.severity = self.severity.upper()
        for pattern in self.conditions.get("cmdline_regex", []):
            self.compiled_cmdline_regex.append(re.compile(pattern))
        for pattern in self.conditions.get("filename_regex", []):
            self.compiled_filename_regex.append(re.compile(pattern))

    def matches(self, event: dict[str, Any]) -> bool:
        """Sprawdza, czy przekazane zdarzenie telemetryczne spełnia wszystkie warunki reguły."""
        if not self.enabled:
            return False

        cond = self.conditions
        ev_type = str(event.get("event", ""))
        uid = int(event.get("uid", 0))
        comm = str(event.get("comm", ""))
        pcomm = str(event.get("pcomm", ""))
        filename = str(event.get("filename", ""))
        cmdline = str(event.get("cmdline", ""))
        access_mode = str(event.get("access_mode", ""))
        dest_ip = str(event.get("dest_ip", ""))
        dest_port = int(event.get("dest_port", 0))
        suid_set = bool(event.get("suid_set", False))
        target_uid = int(event.get("target_uid", -1))

        # 1. Typ wywołania systemowego
        allowed_events = cond.get("events")
        if allowed_events and ev_type not in allowed_events:
            return False

        # 2. Warunek na nieuprzywilejowanego użytkownika (UID != 0)
        if cond.get("require_non_root") is True and uid == 0:
            return False

        # 3. Filtr nazwy procesu (biała / czarna lista)
        comm_in = cond.get("comm_in")
        if comm_in and comm not in comm_in:
            return False

        comm_not_in = cond.get("comm_not_in")
        if comm_not_in and comm in comm_not_in:
            return False

        # 4. Filtr procesu nadrzędnego (np. serwer WWW uruchamiający powłokę)
        pcomm_in = cond.get("pcomm_in")
        if pcomm_in and pcomm not in pcomm_in:
            return False

        pcomm_not_in = cond.get("pcomm_not_in")
        if pcomm_not_in and pcomm in pcomm_not_in:
            return False

        # 5. Tryb dostępu do pliku (READ / WRITE)
        req_access = cond.get("access_mode")
        if req_access and access_mode != req_access:
            return False

        # 6. Dopasowanie ścieżki pliku (dokładne, prefiks, podciąg, wyrażenie regularne)
        exact_files = cond.get("filename_exact")
        if exact_files and filename not in exact_files:
            return False

        prefixes = cond.get("filename_prefixes")
        if prefixes and not any(filename.startswith(p) for p in prefixes):
            return False

        substrings = cond.get("filename_contains")
        if substrings and not any(sub in filename for sub in substrings):
            return False

        if self.compiled_filename_regex and not any(
            rx.search(filename) for rx in self.compiled_filename_regex
        ):
            return False

        # 7. Dopasowanie argumentów linii poleceń (execve)
        if self.compiled_cmdline_regex:
            haystack = cmdline if cmdline else filename
            if not any(rx.search(haystack) for rx in self.compiled_cmdline_regex):
                return False

        # 8. Warunki sieciowe (connect)
        ports_in = cond.get("dest_ports_in")
        if ports_in and dest_port not in ports_in:
            return False

        ports_not_in = cond.get("dest_ports_not_in")
        if ports_not_in and dest_port in ports_not_in:
            return False

        if cond.get("ignore_loopback") is True:
            if dest_ip.startswith("127.") or dest_ip in ("::1", "0.0.0.0", ""):
                return False

        # 9. Bity specjalne SUID/SGID dla chmod
        if cond.get("suid_only") is True and not suid_set:
            return False

        # 10. Docelowy UID przy wywołaniu setuid()
        if "target_uid" in cond and target_uid != int(cond["target_uid"]):
            return False

        return True


def load_rules(rules_path: str) -> list[DetectionRule]:
    """Tworzy listę obiektów DetectionRule na podstawie pliku konfiguracyjnego."""
    raw_data = load_rules_data(rules_path)
    rules_list = raw_data.get("rules", [])
    parsed: list[DetectionRule] = []
    for item in rules_list:
        parsed.append(
            DetectionRule(
                rule_id=str(item.get("id", "R000")),
                name=str(item.get("name", "Nienazwana reguła")),
                severity=str(item.get("severity", "MEDIUM")),
                mitre=str(item.get("mitre", "")),
                description=str(item.get("description", "")),
                enabled=bool(item.get("enabled", True)),
                conditions=dict(item.get("conditions", {})),
            )
        )
    return parsed


class RuleEngine:
    """
    Silnik analizujący zdarzenia telemetryczne, wykonujący deduplikację
    powtarzających się incydentów oraz zbierający statystyki sesji.
    """

    def __init__(
        self,
        rules: list[DetectionRule],
        dedup_window_sec: float = 5.0,
        min_severity: str = "INFO",
    ) -> None:
        self.rules = rules
        self.dedup_window_sec = dedup_window_sec
        self.min_rank = SEVERITY_RANK.get(min_severity.upper(), 1)
        self._recent_alerts: dict[tuple[str, int, str, str], float] = {}

        self.events_processed = 0
        self.alerts_triggered = 0
        self.alerts_suppressed = 0
        self.alerts_by_rule: dict[str, int] = {}
        self.alerts_by_severity: dict[str, int] = {}

    @staticmethod
    def _extract_target_summary(event: dict[str, Any]) -> str:
        """Buduje zwięzły opis celu zdarzenia na potrzeby alarmu i klucza deduplikacji."""
        ev_type = event.get("event", "")
        if ev_type == "connect":
            return f"{event.get('dest_ip', '?')}:{event.get('dest_port', 0)}"
        if ev_type == "execve":
            return str(event.get("cmdline") or event.get("filename") or "")
        if ev_type == "chmod":
            return f"{event.get('filename', '')} (tryb={event.get('chmod_mode', '?')})"
        if ev_type == "setuid":
            return f"uid->{event.get('target_uid', '?')}"
        mode = event.get("access_mode", "")
        suffix = f" [{mode}]" if mode else ""
        return f"{event.get('filename', '')}{suffix}"

    def process_event(
        self,
        event: dict[str, Any],
        now_monotonic: Optional[float] = None,
    ) -> list[dict[str, Any]]:
        """
        Ocenia jedno zdarzenie względem wszystkich aktywnych reguł i zwraca
        listę wygenerowanych alarmów (po odfiltrowaniu duplikatów).
        """
        self.events_processed += 1
        current_time = time.monotonic() if now_monotonic is None else now_monotonic
        target = self._extract_target_summary(event)
        pid = int(event.get("pid", 0))
        comm = str(event.get("comm", ""))

        triggered: list[dict[str, Any]] = []
        for rule in self.rules:
            rank = SEVERITY_RANK.get(rule.severity, 1)
            if rank < self.min_rank:
                continue

            if not rule.matches(event):
                continue

            dedup_key = (rule.rule_id, pid, comm, target)
            last_seen = self._recent_alerts.get(dedup_key)
            if (
                self.dedup_window_sec > 0
                and last_seen is not None
                and (current_time - last_seen) < self.dedup_window_sec
            ):
                self.alerts_suppressed += 1
                continue

            self._recent_alerts[dedup_key] = current_time
            self.alerts_triggered += 1
            self.alerts_by_rule[rule.rule_id] = self.alerts_by_rule.get(rule.rule_id, 0) + 1
            self.alerts_by_severity[rule.severity] = (
                self.alerts_by_severity.get(rule.severity, 0) + 1
            )

            alert = {
                "alert_timestamp": dt.datetime.now(dt.timezone.utc)
                .isoformat()
                .replace("+00:00", "Z"),
                "event_timestamp": event.get("timestamp", ""),
                "rule_id": rule.rule_id,
                "rule_name": rule.name,
                "severity": rule.severity,
                "mitre": rule.mitre,
                "description": rule.description,
                "event": event.get("event", ""),
                "pid": pid,
                "ppid": int(event.get("ppid", 0)),
                "uid": int(event.get("uid", 0)),
                "comm": comm,
                "pcomm": str(event.get("pcomm", "")),
                "target": target,
                "raw_event": event,
            }
            triggered.append(alert)

        return triggered


def format_console_alert(alert: dict[str, Any], use_color: bool = True) -> str:
    """Formatuje czytelny komunikat alarmowy do wypisania w terminalu operatora."""
    sev = alert["severity"]
    color = SEVERITY_COLORS.get(sev, "") if use_color else ""
    bold = ANSI_BOLD if use_color else ""
    reset = ANSI_RESET if use_color else ""
    mitre_tag = f" ({alert['mitre']})" if alert.get("mitre") else ""

    header = (
        f"{color}[ALARM {sev}]{reset} "
        f"{bold}[{alert['rule_id']}] {alert['rule_name']}{reset}{mitre_tag}"
    )
    details = (
        f"  Czas: {alert['event_timestamp'] or alert['alert_timestamp']} | "
        f"Syscall: {alert['event']} | UID: {alert['uid']} | "
        f"Proces: {alert['comm']} (PID={alert['pid']}) <- Rodzic: {alert['pcomm']} (PPID={alert['ppid']})"
    )
    target_line = f"  Cel / Argumenty: {alert['target']}"
    reason_line = f"  Uzasadnienie:    {alert['description']}"
    return "\n".join([header, details, target_line, reason_line])


def run_stream_analysis(
    stream: Iterable[str],
    engine: RuleEngine,
    log_file: Optional[TextIO],
    use_color: bool,
    quiet: bool = False,
) -> int:
    """Przetwarza strumień linii JSONL i wypisuje alarmy w czasie rzeczywistym."""
    running = True

    def handle_stop(_signum: int, _frame: object) -> None:
        nonlocal running
        running = False

    signal.signal(signal.SIGINT, handle_stop)
    signal.signal(signal.SIGTERM, handle_stop)

    for raw_line in stream:
        if not running:
            break
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue

        alerts = engine.process_event(event)
        for alert in alerts:
            if not quiet:
                print(format_console_alert(alert, use_color=use_color), flush=True)
                print("-" * 78, flush=True)
            if log_file is not None:
                log_record = {k: v for k, v in alert.items() if k != "raw_event"}
                log_file.write(json.dumps(log_record, ensure_ascii=False) + "\n")
                log_file.flush()

    return 0


def print_summary(engine: RuleEngine) -> None:
    """Wypisuje podsumowanie sesji monitorowania na standardowe wyjście błędów (stderr)."""
    print("\n" + "=" * 78, file=sys.stderr)
    print("PODSUMOWANIE SESJI MONITORA HIDS (eBPF)", file=sys.stderr)
    print("=" * 78, file=sys.stderr)
    print(f"  Przeanalizowane zdarzenia telemetryczne : {engine.events_processed}", file=sys.stderr)
    print(f"  Zgłoszone alarmy bezpieczeństwa         : {engine.alerts_triggered}", file=sys.stderr)
    print(f"  Wyciszone duplikaty (deduplikacja)      : {engine.alerts_suppressed}", file=sys.stderr)
    if engine.alerts_by_severity:
        sev_summary = ", ".join(
            f"{k}: {v}" for k, v in sorted(engine.alerts_by_severity.items())
        )
        print(f"  Podział wg poziomu ważności             : {sev_summary}", file=sys.stderr)
    if engine.alerts_by_rule:
        rule_summary = ", ".join(
            f"{k}: {v}" for k, v in sorted(engine.alerts_by_rule.items())
        )
        print(f"  Podział wg identyfikatora reguły        : {rule_summary}", file=sys.stderr)
    print("=" * 78, file=sys.stderr)


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    default_rules = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "config",
        "rules.yaml",
    )
    parser = argparse.ArgumentParser(
        description="Analizator telemetrii eBPF i silnik reguł wykrywania włamań (HIDS)."
    )
    parser.add_argument(
        "--rules",
        default=default_rules,
        help="Ścieżka do pliku reguł YAML/JSON (domyślnie: config/rules.yaml).",
    )
    parser.add_argument(
        "--input",
        help="Opcjonalny plik wejściowy JSONL (domyślnie: standardowe wejście stdin).",
    )
    parser.add_argument(
        "--log",
        default="logs/alerts.jsonl",
        help="Ścieżka do pliku dziennika alarmów JSONL (domyślnie: logs/alerts.jsonl).",
    )
    parser.add_argument(
        "--dedup-seconds",
        type=float,
        default=5.0,
        help="Okno czasowe deduplikacji identycznych alarmów w sekundach (domyślnie: 5.0).",
    )
    parser.add_argument(
        "--min-severity",
        default="INFO",
        choices=["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
        help="Minimalny poziom ważności zgłaszanych alarmów.",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Wyłącza kolorowanie ANSI w terminalu.",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Nie wypisuje pojedynczych alarmów na ekran (tylko zapis do pliku i podsumowanie).",
    )
    return parser.parse_args(argv)


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)
    if not os.path.exists(args.rules):
        print(f"[BŁĄD] Nie znaleziono pliku reguł: {args.rules}", file=sys.stderr)
        return 1

    rules = load_rules(args.rules)
    active_count = sum(1 for r in rules if r.enabled)
    print(
        f"[ANALIZATOR] Załadowano {active_count}/{len(rules)} aktywnych reguł z: {args.rules}",
        file=sys.stderr,
    )

    engine = RuleEngine(
        rules=rules,
        dedup_window_sec=args.dedup_seconds,
        min_severity=args.min_severity,
    )

    log_fh: Optional[TextIO] = None
    in_fh: Optional[TextIO] = None
    try:
        if args.log:
            log_dir = os.path.dirname(os.path.abspath(args.log))
            if log_dir:
                os.makedirs(log_dir, exist_ok=True)
            log_fh = open(args.log, "a", encoding="utf-8")

        stream: Iterable[str]
        if args.input:
            in_fh = open(args.input, "r", encoding="utf-8")
            stream = in_fh
        else:
            stream = sys.stdin

        use_color = (not args.no_color) and sys.stdout.isatty()
        run_stream_analysis(
            stream=stream,
            engine=engine,
            log_file=log_fh,
            use_color=use_color,
            quiet=args.quiet,
        )
        print_summary(engine)
        return 0
    finally:
        if in_fh is not None:
            in_fh.close()
        if log_fh is not None:
            log_fh.close()


if __name__ == "__main__":
    sys.exit(main())
