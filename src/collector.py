#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Moduł: collector.py
Opis:  Sonda eBPF (oparta na bibliotece BCC) zbierająca telemetrię bezpieczeństwa
       z jądra systemu Linux (Ubuntu 24.04+) w czasie rzeczywistym.

Monitorowane punkty zaczepienia (tracepoints wywołań systemowych):
  1. syscalls:sys_enter_openat   — otwieranie i modyfikacja plików (np. /etc/shadow)
  2. syscalls:sys_enter_execve   — uruchamianie nowych procesów i ich argumenty
  3. syscalls:sys_enter_connect  — nawiązywanie wychodzących połączeń sieciowych IPv4/IPv6
  4. syscalls:sys_enter_chmod    — zmiana uprawnień plików (wykrywanie bitu SUID/SGID)
  5. syscalls:sys_enter_fchmodat — nowoczesny wariant zmiany uprawnień używany przez narzędzie chmod
  6. syscalls:sys_enter_setuid   — próby zmiany identyfikatora użytkownika (eskalacja do root)

Wyjście:
  Strumień zdarzeń w formacie JSON Lines (NDJSON) na standardowe wyjście (stdout),
  gotowy do przekazania potokiem (pipe) bezpośrednio do modułu analyzer.py.
"""

from __future__ import annotations

import argparse
import ctypes
import datetime as dt
import ipaddress
import json
import os
import signal
import socket
import struct
import sys
import time
from typing import Optional, TextIO

# Kod programu eBPF w języku C kompilowany w locie przez LLVM/Clang (biblioteka BCC).
# Używamy stabilnych punktów tracepoint (TRACEPOINT_PROBE) zamiast kprobe,
# dzięki czemu program działa niezależnie od architektury (x86_64 oraz ARM64)
# oraz wersji jądra Linux 5.x / 6.x (w tym Ubuntu 24.04 z jądrem 6.8).
BPF_PROGRAM_C = r"""
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>

#define EVENT_OPENAT   1
#define EVENT_EXECVE   2
#define EVENT_CONNECT  3
#define EVENT_CHMOD    4
#define EVENT_SETUID   5

#define AF_INET_VAL    2
#define AF_INET6_VAL   10

// Struktura pojedynczego zdarzenia telemetrycznego przesyłanego z jądra do przestrzeni użytkownika
struct telemetry_event_t {
    u32 event_type;
    u32 pid;
    u32 ppid;
    u32 uid;
    u32 flags;
    u32 mode;
    s32 target_uid;
    u16 family;
    u16 dport;
    u32 daddr_v4;
    unsigned __int128 daddr_v6;
    char comm[TASK_COMM_LEN];
    char pcomm[TASK_COMM_LEN];
    char filename[256];
    char arg0[64];
    char arg1[64];
    char arg2[64];
    char arg3[64];
    char arg4[64];
};

// Minimalne struktury adresów gniazd sieciowych (unikamy konfliktów nagłówków jądra)
struct ipv4_sockaddr_t {
    u16 sin_family;
    u16 sin_port;
    u32 sin_addr;
};

struct ipv6_sockaddr_t {
    u16 sin6_family;
    u16 sin6_port;
    u32 sin6_flowinfo;
    unsigned __int128 sin6_addr;
};

// Mapa przechowująca PID-y procesów samego monitora HIDS (ochrona przed pętlą zwrotną)
BPF_HASH(ignored_pids, u32, u8);

// Bufor pierścieniowy perf przekazujący zdarzenia do procesu w Pythonie
BPF_PERF_OUTPUT(events);

// Funkcja pomocnicza wypełniająca metadane procesu (PID, PPID, UID, nazwę procesu i rodzica)
static __always_inline int fill_process_context(struct telemetry_event_t *ev) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;

    // Ignorujemy zdarzenia generowane przez sam kolektor oraz analizator HIDS
    u8 *ignored = ignored_pids.lookup(&pid);
    if (ignored != NULL) {
        return -1;
    }

    ev->pid = pid;
    ev->uid = (u32)bpf_get_current_uid_gid();
    bpf_get_current_comm(&ev->comm, sizeof(ev->comm));

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct task_struct *parent = NULL;
    bpf_probe_read_kernel(&parent, sizeof(parent), &task->real_parent);
    if (parent != NULL) {
        bpf_probe_read_kernel(&ev->ppid, sizeof(ev->ppid), &parent->tgid);
        bpf_probe_read_kernel_str(&ev->pcomm, sizeof(ev->pcomm), parent->comm);
    }

    return 0;
}

// Funkcja pomocnicza odrzucająca bardzo częste odczyty bibliotek współdzielonych (.so),
// aby ograniczyć narzut wydajnościowy bez utraty widoczności plików systemowych i użytkownika.
static __always_inline int is_noisy_library_path(const char *path) {
    if (FILTER_LIBS == 0) {
        return 0;
    }
    // Pomijamy /usr/lib/...
    if (path[0] == '/' && path[1] == 'u' && path[2] == 's' && path[3] == 'r' &&
        path[4] == '/' && path[5] == 'l' && path[6] == 'i' && path[7] == 'b' && path[8] == '/') {
        return 1;
    }
    // Pomijamy /lib/...
    if (path[0] == '/' && path[1] == 'l' && path[2] == 'i' && path[3] == 'b' &&
        (path[4] == '/' || path[4] == '6')) {
        return 1;
    }
    // Pomijamy pamięć podręczną linkera dynamicznego /etc/ld.so.cache
    if (path[0] == '/' && path[1] == 'e' && path[2] == 't' && path[3] == 'c' &&
        path[4] == '/' && path[5] == 'l' && path[6] == 'd' && path[7] == '.' &&
        path[8] == 's' && path[9] == 'o' && path[10] == '.') {
        return 1;
    }
    return 0;
}

// 1. Monitorowanie otwierania plików: openat()
TRACEPOINT_PROBE(syscalls, sys_enter_openat) {
    struct telemetry_event_t ev = {};
    if (fill_process_context(&ev) < 0) {
        return 0;
    }

    ev.event_type = EVENT_OPENAT;
    ev.flags = (u32)args->flags;
    ev.mode = (u32)args->mode;
    ev.target_uid = -1;

    bpf_probe_read_user_str(&ev.filename, sizeof(ev.filename), args->filename);
    if (is_noisy_library_path(ev.filename)) {
        return 0;
    }

    events.perf_submit(args, &ev, sizeof(ev));
    return 0;
}

// 2. Monitorowanie uruchamiania programów: execve()
TRACEPOINT_PROBE(syscalls, sys_enter_execve) {
    struct telemetry_event_t ev = {};
    if (fill_process_context(&ev) < 0) {
        return 0;
    }

    ev.event_type = EVENT_EXECVE;
    ev.target_uid = -1;
    bpf_probe_read_user_str(&ev.filename, sizeof(ev.filename), args->filename);

    // Bezpieczny odczyt pierwszych 5 argumentów linii poleceń (argv[0]..argv[4])
    const char *argp = NULL;
    if (args->argv != NULL) {
        bpf_probe_read_user(&argp, sizeof(argp), &args->argv[0]);
        if (argp != NULL) {
            bpf_probe_read_user_str(&ev.arg0, sizeof(ev.arg0), argp);
        } else {
            return 0;
        }

        argp = NULL;
        bpf_probe_read_user(&argp, sizeof(argp), &args->argv[1]);
        if (argp != NULL) {
            bpf_probe_read_user_str(&ev.arg1, sizeof(ev.arg1), argp);
        } else {
            events.perf_submit(args, &ev, sizeof(ev));
            return 0;
        }

        argp = NULL;
        bpf_probe_read_user(&argp, sizeof(argp), &args->argv[2]);
        if (argp != NULL) {
            bpf_probe_read_user_str(&ev.arg2, sizeof(ev.arg2), argp);
        } else {
            events.perf_submit(args, &ev, sizeof(ev));
            return 0;
        }

        argp = NULL;
        bpf_probe_read_user(&argp, sizeof(argp), &args->argv[3]);
        if (argp != NULL) {
            bpf_probe_read_user_str(&ev.arg3, sizeof(ev.arg3), argp);
        } else {
            events.perf_submit(args, &ev, sizeof(ev));
            return 0;
        }

        argp = NULL;
        bpf_probe_read_user(&argp, sizeof(argp), &args->argv[4]);
        if (argp != NULL) {
            bpf_probe_read_user_str(&ev.arg4, sizeof(ev.arg4), argp);
        }
    }

    events.perf_submit(args, &ev, sizeof(ev));
    return 0;
}

// 3. Monitorowanie połączeń sieciowych: connect()
TRACEPOINT_PROBE(syscalls, sys_enter_connect) {
    if (args->uservaddr == NULL || args->addrlen < 4) {
        return 0;
    }

    u16 family = 0;
    bpf_probe_read_user(&family, sizeof(family), args->uservaddr);
    if (family != AF_INET_VAL && family != AF_INET6_VAL) {
        return 0;
    }

    struct telemetry_event_t ev = {};
    if (fill_process_context(&ev) < 0) {
        return 0;
    }

    ev.event_type = EVENT_CONNECT;
    ev.family = family;
    ev.target_uid = -1;

    if (family == AF_INET_VAL) {
        struct ipv4_sockaddr_t sa4 = {};
        bpf_probe_read_user(&sa4, sizeof(sa4), args->uservaddr);
        if (sa4.sin_port == 0) {
            return 0;
        }
        ev.dport = ntohs(sa4.sin_port);
        ev.daddr_v4 = sa4.sin_addr;
    } else if (family == AF_INET6_VAL) {
        struct ipv6_sockaddr_t sa6 = {};
        bpf_probe_read_user(&sa6, sizeof(sa6), args->uservaddr);
        if (sa6.sin6_port == 0) {
            return 0;
        }
        ev.dport = ntohs(sa6.sin6_port);
        ev.daddr_v6 = sa6.sin6_addr;
    }

    events.perf_submit(args, &ev, sizeof(ev));
    return 0;
}

// 4a. Monitorowanie zmiany uprawnień plików: chmod()
TRACEPOINT_PROBE(syscalls, sys_enter_chmod) {
    struct telemetry_event_t ev = {};
    if (fill_process_context(&ev) < 0) {
        return 0;
    }

    ev.event_type = EVENT_CHMOD;
    ev.mode = (u32)args->mode;
    ev.target_uid = -1;
    bpf_probe_read_user_str(&ev.filename, sizeof(ev.filename), args->filename);

    events.perf_submit(args, &ev, sizeof(ev));
    return 0;
}

// 4b. Monitorowanie zmiany uprawnień plików: fchmodat() (używane przez /bin/chmod)
TRACEPOINT_PROBE(syscalls, sys_enter_fchmodat) {
    struct telemetry_event_t ev = {};
    if (fill_process_context(&ev) < 0) {
        return 0;
    }

    ev.event_type = EVENT_CHMOD;
    ev.mode = (u32)args->mode;
    ev.target_uid = -1;
    bpf_probe_read_user_str(&ev.filename, sizeof(ev.filename), args->filename);

    events.perf_submit(args, &ev, sizeof(ev));
    return 0;
}

// 5. Monitorowanie zmiany identyfikatora użytkownika: setuid()
TRACEPOINT_PROBE(syscalls, sys_enter_setuid) {
    struct telemetry_event_t ev = {};
    if (fill_process_context(&ev) < 0) {
        return 0;
    }

    ev.event_type = EVENT_SETUID;
    ev.target_uid = (s32)args->uid;

    events.perf_submit(args, &ev, sizeof(ev));
    return 0;
}
"""

# Stałe typów zdarzeń zgodne z definicjami w kodzie C
EVENT_NAMES = {
    1: "openat",
    2: "execve",
    3: "connect",
    4: "chmod",
    5: "setuid",
}

# Flagi zapisu dla wywołania openat() w systemie Linux (architektura POSIX/x86/ARM)
O_WRONLY = 0o1
O_RDWR = 0o2
O_CREAT = 0o100
O_TRUNC = 0o1000
O_APPEND = 0o2000
WRITE_MASK = O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND

# Bity specjalne uprawnień uniksowych (SUID / SGID)
S_ISUID = 0o4000
S_ISGID = 0o2000


def decode_c_str(raw_bytes: bytes) -> str:
    """Bezpiecznie dekoduje ciąg bajtów z jądra C do napisu UTF-8."""
    return raw_bytes.split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()


def format_ip(family: int, v4_addr: int, v6_bytes: bytes) -> str:
    """Konwertuje binarny adres IP z jądra na postać tekstową IPv4 lub IPv6."""
    try:
        if family == 2:  # AF_INET
            return socket.inet_ntoa(struct.pack("<I", v4_addr))
        if family == 10:  # AF_INET6
            return str(ipaddress.IPv6Address(v6_bytes))
    except Exception:
        return ""
    return ""


def replay_telemetry(replay_path: str, delay_ms: int, out_file: Optional[TextIO]) -> int:
    """
    Tryb odtwarzania (replay): wczytuje zapisaną wcześniej telemetrię z pliku JSONL
    i wysyła ją na standardowe wyjście. Umożliwia testowanie i demonstrację potoku
    bez uprawnień root lub poza maszyną wirtualną Linux.
    """
    if not os.path.exists(replay_path):
        print(f"[BŁĄD] Plik telemetrii nie istnieje: {replay_path}", file=sys.stderr)
        return 1

    print(f"[KOLEKTOR] Tryb odtwarzania telemetrii z pliku: {replay_path}", file=sys.stderr)
    with open(replay_path, "r", encoding="utf-8") as src:
        for line in src:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            print(stripped, flush=True)
            if out_file is not None:
                out_file.write(stripped + "\n")
                out_file.flush()
            if delay_ms > 0:
                time.sleep(delay_ms / 1000.0)
    return 0


def run_ebpf_collector(
    include_libs: bool,
    extra_ignored_pids: list[int],
    out_file: Optional[TextIO],
) -> int:
    """Kompiluje program eBPF, podpina sondy do jądra i wypisuje telemetrię w JSONL."""
    if os.name != "posix":
        print(
            "[BŁĄD] Sonda eBPF wymaga jądra systemu Linux (np. Ubuntu 24.04 w VirtualBox).\n"
            "       Aby przetestować potok na innym systemie, użyj flagi: --replay tests/sample_telemetry.jsonl",
            file=sys.stderr,
        )
        return 1

    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print(
            "[BŁĄD] Uruchomienie sondy eBPF wymaga uprawnień administratora (sudo).",
            file=sys.stderr,
        )
        return 1

    try:
        from bcc import BPF  # type: ignore
    except ImportError:
        print(
            "[BŁĄD] Nie znaleziono biblioteki Python BCC (python3-bpfcc).\n"
            "       Zainstaluj wymagane pakiety na Ubuntu 24.04 poleceniem:\n"
            "       sudo apt update && sudo apt install -y bpfcc-tools python3-bpfcc linux-headers-$(uname -r)",
            file=sys.stderr,
        )
        return 1

    filter_flag = "0" if include_libs else "1"
    program_source = BPF_PROGRAM_C.replace("FILTER_LIBS", filter_flag)

    print("[KOLEKTOR] Kompilacja i ładowanie programu eBPF do jądra Linux...", file=sys.stderr)
    bpf = BPF(text=program_source)

    # Rejestracja PID-ów monitora na liście ignorowanych (brak sprzężenia zwrotnego)
    ignored_map = bpf["ignored_pids"]
    pids_to_ignore = {os.getpid(), os.getppid(), *extra_ignored_pids}
    for pid in pids_to_ignore:
        if pid > 0:
            ignored_map[ctypes.c_uint32(pid)] = ctypes.c_uint8(1)

    running = True

    def stop_handler(_signum: int, _frame: object) -> None:
        nonlocal running
        running = False

    signal.signal(signal.SIGINT, stop_handler)
    signal.signal(signal.SIGTERM, stop_handler)

    def handle_perf_event(_cpu: int, data: int, _size: int) -> None:
        ev = bpf["events"].event(data)
        event_name = EVENT_NAMES.get(ev.event_type, "unknown")

        comm = decode_c_str(bytes(ev.comm))
        pcomm = decode_c_str(bytes(ev.pcomm))
        filename = decode_c_str(bytes(ev.filename))

        cmdline = ""
        if event_name == "execve":
            # W punkcie sys_enter_execve jądro nie zmieniło jeszcze pola task->comm
            # (zawiera ono nazwę procesu wywołującego po fork()). Rzeczywistą nazwą
            # uruchamianego programu jest nazwa bazowa ścieżki przekazywanej do execve().
            if filename:
                exec_base = os.path.basename(filename.rstrip("/"))
                if exec_base:
                    comm = exec_base
            args_list = [
                decode_c_str(bytes(raw))
                for raw in (ev.arg0, ev.arg1, ev.arg2, ev.arg3, ev.arg4)
            ]
            args_clean = [a for a in args_list if a]
            cmdline = " ".join(args_clean) if args_clean else filename

        access_mode = ""
        if event_name == "openat":
            access_mode = "WRITE" if (ev.flags & WRITE_MASK) else "READ"

        dest_ip = ""
        dest_port = 0
        if event_name == "connect":
            v6_raw = bytes(ctypes.string_at(ctypes.addressof(ev) + type(ev).daddr_v6.offset, 16))
            dest_ip = format_ip(ev.family, ev.daddr_v4, v6_raw)
            dest_port = int(ev.dport)

        chmod_mode = ""
        suid_set = False
        if event_name == "chmod":
            chmod_mode = f"0{ev.mode & 0o7777:04o}"
            suid_set = bool(ev.mode & (S_ISUID | S_ISGID))

        record = {
            "timestamp": dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z"),
            "event": event_name,
            "pid": int(ev.pid),
            "ppid": int(ev.ppid),
            "uid": int(ev.uid),
            "comm": comm,
            "pcomm": pcomm,
            "filename": filename,
            "cmdline": cmdline,
            "access_mode": access_mode,
            "flags": int(ev.flags),
            "dest_ip": dest_ip,
            "dest_port": dest_port,
            "chmod_mode": chmod_mode,
            "suid_set": suid_set,
            "target_uid": int(ev.target_uid),
        }

        serialized = json.dumps(record, ensure_ascii=False)
        try:
            print(serialized, flush=True)
            if out_file is not None:
                out_file.write(serialized + "\n")
                out_file.flush()
        except BrokenPipeError:
            nonlocal running
            running = False

    bpf["events"].open_perf_buffer(handle_perf_event, page_cnt=64)
    print(
        f"[KOLEKTOR] Sondy eBPF aktywne (ignorowane PID: {sorted(pids_to_ignore)}). "
        "Naciśnij Ctrl+C, aby zakończyć.",
        file=sys.stderr,
    )

    while running:
        try:
            bpf.perf_buffer_poll(timeout=200)
        except KeyboardInterrupt:
            break

    print("[KOLEKTOR] Zatrzymano zbieranie telemetrii eBPF.", file=sys.stderr)
    return 0


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Kolektor telemetrii systemowej eBPF dla prototypu HIDS (Temat 3)."
    )
    parser.add_argument(
        "--output",
        help="Opcjonalna ścieżka zapisu surowego strumienia telemetrii JSONL do pliku.",
    )
    parser.add_argument(
        "--ignore-pid",
        type=int,
        action="append",
        default=[],
        help="Dodatkowy identyfikator procesu (PID) do wykluczenia z monitorowania.",
    )
    parser.add_argument(
        "--include-libs",
        action="store_true",
        help="Wyłącza filtrowanie odczytów bibliotek systemowych (/lib, /usr/lib).",
    )
    parser.add_argument(
        "--replay",
        help="Ścieżka do pliku JSONL — odtwarza zapisaną telemetrię zamiast ładować eBPF.",
    )
    parser.add_argument(
        "--replay-delay-ms",
        type=int,
        default=50,
        help="Opóźnienie między zdarzeniami w trybie --replay (w milisekundach, domyślnie 50).",
    )
    return parser.parse_args(argv)


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)
    out_file: Optional[TextIO] = None
    try:
        if args.output:
            os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
            out_file = open(args.output, "a", encoding="utf-8")

        if args.replay:
            return replay_telemetry(args.replay, args.replay_delay_ms, out_file)

        return run_ebpf_collector(
            include_libs=args.include_libs,
            extra_ignored_pids=args.ignore_pid,
            out_file=out_file,
        )
    finally:
        if out_file is not None:
            out_file.close()


if __name__ == "__main__":
    sys.exit(main())
