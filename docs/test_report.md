# Raport z testów i eksperymentów (`docs/test_report.md`)

> Dokument przygotowany przez zespół QA / Red Team (**Nazarii Lozynskyi**, **Taras Lutsenko**) we współpracy z sekcją Analizatora (**Hleb Malynkin**, **Maksym Kuznietsov**).

---

## 1. Metodologia testowania

Weryfikacja prototypu HIDS została podzielona na dwa etapy:
1. **Testy automatyczne silnika reguł (`tests/test_analyzer.py`)** — powtarzalne testy jednostkowe i integracyjne sprawdzające poprawność parsera YAML, brak fałszywych alarmów (*False Positives*), wykrywalność wszystkich 11 reguł (*True Positives*), działanie okna deduplikacji (5 s) oraz pełny potok `collector.py --replay | analyzer.py`.
2. **Eksperymenty żywe w maszynie wirtualnej Ubuntu 24.04 LTS (`attacks/run_all_attacks.sh`)** — uruchomienie 7 bezpiecznych skryptów symulujących zachowanie włamywacza przy aktywnej sondzie jądra eBPF (`sudo ./run_hids.sh`).

---

## 2. Wyniki testów automatycznych

Polecenie uruchomieniowe:
```bash
python3 -m unittest discover -s tests -v
```

| Test automatyczny | Zakres weryfikacji | Wynik |
|---|---|---|
| `test_all_11_rules_loaded` | Wczytanie kompletu 11 reguł `R001`–`R011` z `config/rules.yaml` | **ZALICZONY (OK)** |
| `test_builtin_yaml_parser_consistency` | Zgodność 1:1 wbudowanego parsera YAML z biblioteką `PyYAML` | **ZALICZONY (OK)** |
| `test_benign_events_do_not_trigger_false_positives` | 8 typowych legalnych operacji (`sshd`, `ls /etc/passwd`, `ssh`, `visudo`, `curl :443`, `chmod 755`, `sudo`) | **0 fałszywych alarmów (OK)** |
| `test_each_attack_rule_triggers_expected_rule_id` | Weryfikacja wyzwalania każdej reguły `R001`–`R011` osobnym wektorem ataku | **11/11 wykrytych (OK)** |
| `test_deduplication_window` | Wyciszenie duplikatu po 2 s i ponowny alarm po upływie 6 s | **ZALICZONY (OK)** |
| `test_end_to_end_replay_pipeline` | Pełny potok CLI z zapisem do `alerts_test.jsonl` (14 zdarzeń → 11 unikalnych alarmów, 1 duplikat wyciszony, 3 zdarzenia tła zignorowane) | **ZALICZONY (OK)** |

---

## 3. Matryca eksperymentów symulacyjnych w Ubuntu 24.04 VM

Podczas uruchomienia `./attacks/run_all_attacks.sh` przy włączonym `sudo ./run_hids.sh` testowane są następujące scenariusze:

| Skrypt symulacyjny | Wykonywana akcja w systemie | Przechwycony syscall eBPF | Oczekiwane reguły | Status detekcji |
|---|---|---|---|---|
| `01_read_shadow.sh` | `head -n 1 /etc/shadow` (jako zwykły użytkownik) | `sys_enter_openat` (`READ`) | **R001** (`CRITICAL`) | **Wykryto** *(nawet przy odmowie `EACCES` jądra)* |
| `02_ssh_keys_theft.sh` | `cat .../id_rsa` oraz dopisanie klucza do `authorized_keys` | `sys_enter_openat` (`READ` i `WRITE`) | **R002** (`HIGH`), **R004** (`HIGH`) | **Wykryto** |
| `03_modify_config_attempt.sh` | Próba otwarcia `/etc/crontab` w trybie dopisywania (`"a"`) | `sys_enter_openat` (`WRITE`) | **R003** (`CRITICAL`) | **Wykryto** *(plik systemowy nienaruszony)* |
| `04_reverse_shell_sim.sh` | `bash -c 'exec 3<>/dev/tcp/127.0.0.1/4444 ...'` | `sys_enter_execve` + `sys_enter_connect` | **R006** (`CRITICAL`), **R009** (`HIGH`), **R010** (`CRITICAL`) | **Wykryto wielowarstwowo** |
| `05_webshell_spawn_sim.sh` | Proces `php-fpm` uruchamiający podproces `/usr/bin/whoami` | `sys_enter_execve` (`pcomm=php-fpm`) | **R005** (`CRITICAL`) | **Wykryto** |
| `06_suid_and_setuid_sim.sh` | `chmod u+s /tmp/...` oraz `os.setuid(0)` z konta nie-root | `sys_enter_fchmodat` + `sys_enter_setuid` | **R008** (`CRITICAL`), **R011** (`HIGH`) | **Wykryto** |
| `07_tmp_dropper_sim.sh` | Utworzenie i uruchomienie `/tmp/hids_test_dropper_$$.sh` | `sys_enter_execve` | **R007** (`HIGH`) | **Wykryto** |

---

## 4. Kluczowe wnioski z eksperymentów

1. **Wielowarstwowość detekcji (*Defense in Depth*):** W scenariuszu 04 (*Reverse Shell*) pojedynczy atak został wykryty niezależnie na trzech poziomach: analizy argumentów uruchomienia (`R006`), docelowego portu TCP `4444` (`R009`) oraz faktu, że gniazdo sieciowe otworzył bezpośrednio proces `bash` (`R010`). Nawet gdyby atakujący zmienił port na `443` i zaciemnił argumenty w skrypcie, reguła `R010` nadal wykryje połączenie sieciowe z powłoki!
2. **Wykrywanie nieudanych prób włamania:** Ponieważ sonda eBPF działa na wejściu do wywołania systemowego (`sys_enter_*`), monitor alarmuje o próbie odczytu `/etc/shadow` lub zapisu do `/etc/crontab` zanim jeszcze system uprawnień Linuksa zablokuje operację. Daje to administratorowi wczesne ostrzeżenie o obecności intruza prowadzącego rekonesans.
3. **Ograniczenia prototypu (znane kierunki rozwoju):**
   - Ścieżki względne przekazywane do `openat` względem deskryptora katalogu (`dfd != AT_FDCWD`) są odczytywane w postaci przekazanej przez proces (rozwiązaniem w pełnych systemach EDR jest śledzenie struktur `dentry` w punktach LSM / `security_file_open`).
   - Złożone zaciemnianie nazw binariów (np. skopiowanie `/bin/cat` pod nazwę `/tmp/sshd`) w odniesieniu do białych list `comm_not_in` można w przyszłości wzmocnić weryfikacją pełnej ścieżki obrazu wykonywalnego procesu (`/proc/<pid>/exe`).
