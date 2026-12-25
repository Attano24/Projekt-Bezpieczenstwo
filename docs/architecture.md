# Architektura systemu HIDS opartego na eBPF (`docs/architecture.md`)

## 1. Przegląd architektoniczny

Prototyp składa się z dwóch odseparowanych warstw komunikujących się jednokierunkowym strumieniem telemetrii w formacie **JSON Lines (NDJSON)**:

```mermaid
flowchart LR
    subgraph Kernel["Przestrzeń jądra Linux (Kernel Space)"]
        TP1["sys_enter_openat"]
        TP2["sys_enter_execve"]
        TP3["sys_enter_connect"]
        TP4["sys_enter_chmod / fchmodat"]
        TP5["sys_enter_setuid"]
        BPF["Program eBPF (C / BCC)<br/>Filtr PID + Filtr /lib"]
        PERF["Bufor BPF_PERF_OUTPUT"]
        TP1 & TP2 & TP3 & TP4 & TP5 --> BPF --> PERF
    end

    subgraph User["Przestrzeń użytkownika (User Space)"]
        COL["src/collector.py<br/>(dekodowanie i JSONL)"]
        ANA["src/analyzer.py<br/>(Silnik Reguł + Deduplikacja)"]
        RULES["config/rules.yaml<br/>(11 reguł detekcji)"]
        TERM["Konsola operatora<br/>(kolorowe alarmy ANSI)"]
        LOG["logs/alerts.jsonl<br/>(trwały dziennik incydentów)"]

        PERF --> COL
        COL -- "potok stdout | stdin" --> ANA
        RULES --> ANA
        ANA --> TERM
        ANA --> LOG
    end
```

### Dlaczego taka architektura?
1. **Bezpieczeństwo jądra (Weryfikator eBPF):** Kod ładowany do jądra przechodzi rygorystyczną weryfikację statyczną (zakaz nieskończonych pętli, kontrola granic pamięci `bpf_probe_read_user_str`). Błąd w programie eBPF nie może zawiesić ani uszkodzić jądra systemu operacyjnego.
2. **Separacja uprawnień:** Tylko `collector.py` wymaga uprawnień administratora (`CAP_BPF` / `root`). Złożone przetwarzanie napisów, wyrażeń regularnych i plików YAML odbywa się w `analyzer.py` bez uprawnień uprzywilejowanych.
3. **Testowalność:** Ponieważ granica między modułami to zwykły tekstowy strumień JSONL, analizator można testować deterministycznie na nagranych plikach (`tests/sample_telemetry.jsonl`) na dowolnym systemie operacyjnym.

---

## 2. Kontrakt danych — format zdarzenia telemetrycznego (JSONL)

Każde zdarzenie wyemitowane przez `collector.py` stanowi pojedynczy obiekt JSON w jednej linii:

```json
{
  "timestamp": "2026-12-24T20:00:05.000Z",
  "event": "execve",
  "pid": 3180,
  "ppid": 1540,
  "uid": 33,
  "comm": "whoami",
  "pcomm": "php-fpm",
  "filename": "/usr/bin/whoami",
  "cmdline": "/usr/bin/whoami",
  "access_mode": "",
  "flags": 0,
  "dest_ip": "",
  "dest_port": 0,
  "chmod_mode": "",
  "suid_set": false,
  "target_uid": -1
}
```

### Opis pól telemetrii
| Pole | Typ | Znaczenie |
|---|---|---|
| `timestamp` | `string` | Czas zarejestrowania zdarzenia w standardzie ISO-8601 (UTC). |
| `event` | `string` | Kategoria wywołania systemowego: `openat`, `execve`, `connect`, `chmod`, `setuid`. |
| `pid` / `ppid` | `int` | Identyfikator bieżącego procesu (`tgid`) oraz procesu rodzica (`real_parent->tgid`). |
| `uid` | `int` | Rzeczywisty identyfikator użytkownika wykonującego wywołanie systemowe. |
| `comm` / `pcomm` | `string` | Nazwa wykonywanego programu oraz nazwa procesu nadrzędnego (rodzica). |
| `filename` | `string` | Ścieżka otwieranego/uruchamianego/modyfikowanego pliku (do 255 bajtów). |
| `cmdline` | `string` | Złożone pierwsze 5 argumentów wywołania `execve` (`argv[0]..argv[4]`). |
| `access_mode` | `string` | Dla `openat`: `"WRITE"` (gdy ustawiono flagi zapisu/tworzenia/obcięcia) lub `"READ"`. |
| `dest_ip` / `dest_port` | `string` / `int` | Docelowy adres IPv4/IPv6 oraz port TCP/UDP dla wywołania `connect`. |
| `chmod_mode` / `suid_set` | `string` / `bool` | Ósemkowy zapis praw dostępu (np. `"04755"`) oraz flaga obecności bitu SUID/SGID. |
| `target_uid` | `int` | Docelowy identyfikator UID przekazywany do `setuid()` (np. `0` dla konta `root`). |

---

## 3. Ograniczenie narzutu wydajnościowego

- **Filtrowanie wczesne w jądrze:** Odczyty bibliotek współdzielonych (`/lib/*`, `/usr/lib/*`, `/etc/ld.so.cache`) oraz zdarzenia własnych procesów HIDS (`ignored_pids`) są odrzucane w przestrzeni jądra zanim trafią do bufora `perf`.
- **Brak aktywnego odpytywania (polling):** Proces w przestrzeni użytkownika usypia na `perf_buffer_poll(timeout=200)` i budzi się wyłącznie wtedy, gdy jądro zapisze nowe strony zdarzeń.
- **Deduplikacja w pamięci O(1):** Słownik ostatnich alarmów w `RuleEngine` zapobiega zalewaniu terminala i dysku powtarzającymi się komunikatami.
