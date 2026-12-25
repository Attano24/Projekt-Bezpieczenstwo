# Wykrywanie podejrzanych zachowań systemu za pomocą eBPF (Prototyp HIDS)

> **Przedmiot:** Bezpieczeństwo w systemach operacyjnych i programowaniu systemów  
> **Temat 3:** Wykrywanie podejrzanych zachowań systemu za pomocą eBPF  
> **Środowisko docelowe:** Maszyna wirtualna Ubuntu 24.04 LTS (VirtualBox), Python 3 + BCC (`python3-bpfcc`)

---

## 1. Opis projektu

Projekt implementuje lekki system wykrywania włamań na poziomie hosta (**HIDS** — *Host-based Intrusion Detection System*) wykorzystujący technologię jądra Linux **eBPF** (*extended Berkeley Packet Filter*). Zamiast oczekiwać na skutki włamania, monitor obserwuje wywołania systemowe wewnątrz jądra w czasie rzeczywistym, przekazuje strumień **telemetrii** do przestrzeni użytkownika i zgłasza alarmy w momencie wykrycia anomalii (np. odczyt `/etc/shadow` przez nieuprawniony program, uruchomienie powłoki przez serwer WWW, próba nadania bitu SUID czy połączenie typu *reverse shell*).

### Główne cechy rozwiązania
- **Stabilne punkty zaczepienia (`TRACEPOINT_PROBE`):** monitorowanie 6 punktów śledzenia (`sys_enter_openat`, `sys_enter_execve`, `sys_enter_connect`, `sys_enter_chmod`, `sys_enter_fchmodat`, `sys_enter_setuid`) — niezależnie od architektury procesora (`x86_64` / `ARM64`).
- **Ochrona przed pętlą zwrotną i szumem:** filtrowanie własnych identyfikatorów PID monitora oraz odczytów bibliotek współdzielonych (`/lib`, `/usr/lib`) bezpośrednio w kodzie eBPF w jądrze.
- **Deklaratywny silnik reguł (`config/rules.yaml`):** 11 reguł bezpieczeństwa z uzasadnieniem, białymi listami legalnych procesów, mapowaniem do **MITRE ATT&CK** oraz oknem deduplikacji alarmów (5 s).
- **Bezpieczny zestaw symulacji ataków (`attacks/`):** 7 odizolowanych skryptów testowych sprawdzających skuteczność detekcji bez uszkadzania systemu w maszynie wirtualnej.

---

## 2. Skład zespołu i podział ról (11 osób)

Zgodnie ze wskazówką projektową (*„nie ma wiedzy tylko w jednej głowie”*), każdy moduł projektu prowadzony jest przez **co najmniej dwie osoby**:

| Moduł / Rola w projekcie | Członkowie zespołu | Zakres odpowiedzialności |
|---|---|---|
| **1. Lider Zespołu i Architektura** | **Dmytro Lozynskyi** | Koordynacja prac, repozytorium Git, kontrakt danych JSONL, integracja modułów i przegląd kodu. |
| **2. Środowisko VM i DevOps** | **Bartłomiej Paczesny**, **Kamil Kumszczyński** | Konfiguracja VirtualBox + Ubuntu 24.04, skrypty `setup.sh` i `run_hids.sh`, dokumentacja `INSTALL.md`. |
| **3. Analityka Bezpieczeństwa (Reguły)** | **Daryna Moiseieva**, **Tymon Mickiewicz** | Projektowanie reguł detekcji (`reguly-wstepne.md`, `config/rules.yaml`), eliminacja *false positives*, uzasadnienia (`docs/rules_justification.md`). |
| **4. Programowanie Sond eBPF (Jądro)** | **Denys Melnyk**, **Dmytro Medyk** | Implementacja programu eBPF w C/BCC (`src/collector.py`), obsługa bufora `BPF_PERF_OUTPUT` i serializacja telemetrii. |
| **5. Silnik Analizatora i Alarmy** | **Hleb Malynkin**, **Maksym Kuznietsov** | Implementacja silnika reguł (`src/analyzer.py`), deduplikacja, logowanie JSONL, testy jednostkowe (`tests/test_analyzer.py`). |
| **6. Zespół Red Team / QA (Testy)** | **Nazarii Lozynskyi**, **Taras Lutsenko** | Opracowanie bezpiecznych symulatorów ataków (`attacks/*.sh`), weryfikacja wykrywalności w VM, raport z eksperymentów (`docs/test_report.md`). |

---

## 3. Struktura repozytorium

```text
Projekt Bezpieczenstwo/
├── README.md                                    # Opis główny projektu i szybki start
├── INSTALL.md                                   # Instrukcja konfiguracji VM Ubuntu 24.04 krok po kroku
├── dziennik.md                                  # Dziennik decyzji projektowych zespołu
├── reguly-wstepne.md                            # Wstępne reguły wypracowane na zajęciach wprowadzających
├── setup.sh                                     # Automatyczna instalacja zależności BCC na Ubuntu 24.04
├── run_hids.sh                                  # Skrypt uruchamiający potok monitora (live lub --demo)
├── config/
│   └── rules.yaml                               # Konfiguracja 11 reguł wykrywania HIDS
├── src/
│   ├── collector.py                             # Sonda eBPF (Python + BCC) zbierająca telemetrię z jądra
│   └── analyzer.py                              # Silnik reguł, deduplikacja i raportowanie alarmów
├── attacks/
│   ├── run_all_attacks.sh                       # Zbiorcze uruchomienie wszystkich symulacji ataków
│   ├── 01_read_shadow.sh                        # Symulacja odczytu /etc/shadow (R001)
│   ├── 02_ssh_keys_theft.sh                     # Kradzież kluczy SSH i wpis do authorized_keys (R002, R004)
│   ├── 03_modify_config_attempt.sh              # Próba zapisu do /etc/crontab (R003)
│   ├── 04_reverse_shell_sim.sh                  # Symulacja reverse shell /dev/tcp na port 4444 (R006, R009, R010)
│   ├── 05_webshell_spawn_sim.sh                 # Uruchomienie polecenia przez proces php-fpm (R005)
│   ├── 06_suid_and_setuid_sim.sh                # Nadanie bitu SUID oraz wywołanie setuid(0) (R008, R011)
│   └── 07_tmp_dropper_sim.sh                    # Uruchomienie skryptu z katalogu /tmp (R007)
├── tests/
│   ├── sample_telemetry.jsonl                   # Zapisany strumień telemetrii do testów i trybu demo
│   └── test_analyzer.py                         # Testy automatyczne silnika reguł (unittest)
└── docs/
    ├── architecture.md                          # Szczegóły architektury i schemat zdarzeń JSONL
    ├── rules_justification.md                   # Katalog reguł R001-R011 wraz z uzasadnieniem
    ├── test_report.md                           # Raport z przeprowadzonych eksperymentów i testów
    ├── Dokumentacja_Projektu_eBPF_HIDS.docx     # Pełna dokumentacja końcowa (Microsoft Word)
    └── Prezentacja_eBPF_HIDS.pptx               # Prezentacja projektowa — 12 slajdów (PowerPoint)
```

---

## 4. Szybki start (w maszynie wirtualnej Ubuntu 24.04)

> **Ważne:** Wszystkie testy praktyczne wykonujemy wyłącznie wewnątrz odizolowanej maszyny wirtualnej!

### Krok 1: Instalacja wymaganych pakietów
```bash
chmod +x setup.sh
./setup.sh
```

### Krok 2: Uruchomienie monitora HIDS (Terminal 1)
```bash
sudo ./run_hids.sh
```

### Krok 3: Uruchomienie symulowanych ataków (Terminal 2)
```bash
./attacks/run_all_attacks.sh
```
W pierwszym terminalu pojawią się kolorowe alarmy w czasie rzeczywistym, a pełny zapis incydentów trafi do pliku `logs/alerts.jsonl`.

### Tryb demonstracyjny i testy jednostkowe (bez uprawnień `root`)
```bash
# Odtworzenie zapisanego strumienia telemetrii:
./run_hids.sh --demo

# Uruchomienie zestawu testów automatycznych:
python3 -m unittest discover -s tests -v
```
