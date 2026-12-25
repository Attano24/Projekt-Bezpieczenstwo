# Dziennik decyzji projektowych (`dziennik.md`)

> **Przedmiot:** Bezpieczeństwo w systemach operacyjnych i programowaniu systemów  
> **Temat 3:** Wykrywanie podejrzanych zachowań systemu za pomocą eBPF  
> **Zespół (11 osób):** Dmytro Lozynskyi, Bartłomiej Paczesny, Kamil Kumszczyński, Daryna Moiseieva, Tymon Mickiewicz, Denys Melnyk, Dmytro Medyk, Hleb Malynkin, Maksym Kuznietsov, Nazarii Lozynskyi, Taras Lutsenko

---

## Wpis 1 — Organizacja pracy zespołu i środowisko bazowe (Tydzień 1)

### Podjęte decyzje
1. **Środowisko izolowane:** Zdecydowaliśmy, że wszystkie eksperymenty z wywołaniami systemowymi oraz skryptami symulującymi ataki wykonujemy wyłącznie w maszynach wirtualnych **Ubuntu 24.04 LTS** na **VirtualBox** (2 vCPU, 4 GB RAM, 20 GB dysku).
2. **Zasada dublowania kompetencji (*„nie ma wiedzy tylko w jednej głowie”*):** Zespół 11-osobowy podzieliliśmy na 5 dwuosobowych sekcji technicznych wspieranych przez lidera integracji:
   - *Koordynacja i architektura:* **Dmytro Lozynskyi**
   - *Środowisko VM i automatyzacja (DevOps):* **Bartłomiej Paczesny**, **Kamil Kumszczyński**
   - *Projektowanie reguł bezpieczeństwa:* **Daryna Moiseieva**, **Tymon Mickiewicz**
   - *Sondy jądra eBPF (`collector.py`):* **Denys Melnyk**, **Dmytro Medyk**
   - *Silnik reguł i alarmowanie (`analyzer.py`):* **Hleb Malynkin**, **Maksym Kuznietsov**
   - *Symulacje ataków i testy QA (`attacks/`):* **Nazarii Lozynskyi**, **Taras Lutsenko**
3. **Wnioski z pierwszych obserwacji (`execsnoop-bpfcc`, `opensnoop-bpfcc`):**
   - Narzędzie `opensnoop-bpfcc` ujawniło ogromną liczbę odczytów bibliotek `.so` z `/lib` i `/usr/lib` oraz pliku `/etc/ld.so.cache` przy starcie każdego programu, a także częste odczyty `/etc/passwd` przez zwykłe polecenia (np. `ls -l`) w celu mapowania UID na nazwy kont.
   - Wniosek projektowy: nie należy alarmować przy każdym odczycie `/etc/passwd`, lecz alarmować przy **każdej próbie otwarcia `/etc/shadow`** oraz przy otwarciu `/etc/passwd` w **trybie zapisu (`WRITE`)**.

---

## Wpis 2 — Wybór stosu technologicznego i punktów zaczepienia eBPF (Tydzień 2)

### Podjęte decyzje
1. **Python 3 + BCC (`python3-bpfcc`):** Wybraliśmy bibliotekę BCC zamiast niskopoziomowego C + `libbpf`, ponieważ BCC jest natywnie dostępne w repozytoriach Ubuntu 24.04, kompiluje kod C eBPF w locie i pozwala szybciej iterować nad formatem telemetrii przy zachowaniu pełnej wydajności w jądrze.
2. **Tracepoints zamiast kprobes (`TRACEPOINT_PROBE` vs `kprobe`):**
   - *Problem:* W nowszych jądrach Linux (5.x / 6.8 w Ubuntu 24.04) funkcje `__x64_sys_*` stosują dodatkową warstwę opakowującą rejestry (`pt_regs`), a ich nazwy różnią się między architekturami `x86_64` i `ARM64`.
   - *Decyzja:* Zastosowaliśmy stabilne punkty śledzenia jądra `syscalls:sys_enter_openat`, `sys_enter_execve`, `sys_enter_connect`, `sys_enter_chmod`, `sys_enter_fchmodat` oraz `sys_enter_setuid`. Zapewnia to przenośność i czytelny dostęp do argumentów (`args->filename`, `args->flags`, `args->uservaddr`, `args->mode`).
3. **Rozdzielenie architektury na dwa procesy połączone potokiem (UNIX pipe):**
   - `collector.py` działa z uprawnieniami `root` (wymagane do załadowania programu eBPF) i zajmuje się wyłącznie zbieraniem telemetrii oraz wypisywaniem jej w formacie **JSON Lines (NDJSON)**.
   - `analyzer.py` działa jako zwykły proces użytkownika, czyta strumień JSONL ze standardowego wejścia i dopasowuje reguły z `config/rules.yaml`. Zwiększa to bezpieczeństwo (zasada minimalnych uprawnień) oraz pozwala testować analizator na zapisanych plikach (`--replay`) bez uprawnień administratora.

---

## Wpis 3 — Ochrona przed szumem i pętlą zwrotną (Tydzień 3)

### Napotkane wyzwania i rozwiązania
1. **Ryzyko pętli zwrotnej (sprzężenia zwrotnego):** Gdy monitor wypisuje alarm lub zapisuje log do pliku, sam generuje wywołania systemowe, które mogłyby ponownie trafić do sondy eBPF.
   - *Rozwiązanie:* Dodaliśmy mapę haszującą eBPF `BPF_HASH(ignored_pids, u32, u8)` w przestrzeni jądra. Kolektor rejestruje w niej swój PID, PID rodzica oraz przekazane przez `--ignore-pid` identyfikatory skryptu uruchomieniowego.
2. **Nazwa procesu w `sys_enter_execve`:**
   - *Obserwacja techniczna:* W momencie wejścia do wywołania `execve` pole `task->comm` w jądrze zawiera jeszcze nazwę procesu rodzica po `fork()`, zanim jądro załaduje nowy obraz binarny.
   - *Rozwiązanie:* Dla zdarzeń `execve` kolektor wyznacza docelową nazwę uruchamianego programu na podstawie nazwy bazowej ścieżki `filename` (np. `/usr/bin/whoami` → `whoami`), zachowując w `pcomm` rzeczywistą nazwę procesu nadrzędnego (`real_parent->comm`).
3. **Wsparcie dla `fchmodat` obok `chmod`:** Narzędzie systemowe `/bin/chmod` w nowoczesnym GNU coreutils korzysta z wywołania `fchmodat`, a nie starego `chmod`. Podpięliśmy oba punkty tracepoint, aby niezawodnie wykrywać nadawanie bitu SUID (`chmod u+s`).

---

## Wpis 4 — Strojenie reguł, deduplikacja i symulacje Red Team (Tydzień 4)

### Podjęte decyzje
1. **Okno deduplikacji (5 sekund):** Jedno polecenie w terminalu potrafi wywołać kilkukrotne otwarcie tego samego pliku lub powtórzenie połączenia. Wprowadziliśmy w `RuleEngine` pamięć podręczną kluczy `(rule_id, pid, comm, target)` z oknem `5.0 s`, co wyeliminowało zduplikowane powiadomienia.
2. **Bezpieczeństwo skryptów testowych (`attacks/*.sh`):**
   - Skrypty atakujące nigdy nie modyfikują plików systemowych VM.
   - W teście modyfikacji `/etc/crontab` (`03_modify_config_attempt.sh`) oraz `setuid(0)` (`06_suid_and_setuid_sim.sh`) wymuszamy wykonanie z nieuprzywilejowanego konta (nawet jeśli ktoś uruchomi skrypt przez `sudo`, uprawnienia są obniżane do `nobody`). Jądro odrzuca operację błędem `EACCES`/`EPERM`, ale punkt `sys_enter_*` rejestruje próbę ataku i wyzwala alarm HIDS!
3. **Brak twardej zależności od `pip`:** Dodaliśmy w `analyzer.py` lekki, wbudowany parser podzbioru YAML zgodny z `PyYAML` (potwierdzone testem jednostkowym), dzięki czemu projekt działa natychmiast na czystej instalacji Pythona 3.

---

## Wpis 5 — Dokumentacja końcowa i przygotowanie prezentacji (Tydzień 5)

1. Zespół zebrał pełne uzasadnienia dla wszystkich **11 reguł (`R001`–`R011`)** wraz z odniesieniami do matrycy **MITRE ATT&CK** w pliku `docs/rules_justification.md`.
2. Uruchomiono komplet testów jednostkowych i integracyjnych (`tests/test_analyzer.py` — 6/6 testów zakończonych sukcesem, 0 *false positives* na ruchu referencyjnym, 100% wykrywalności 11 wektorów testowych).
3. Przygotowano raport końcowy w formacie Microsoft Word (`docs/Dokumentacja_Projektu_eBPF_HIDS.docx`) oraz prezentację zespołu liczącą 12 slajdów (`docs/Prezentacja_eBPF_HIDS.pptx`), koncentrującą się na zrozumieniu koncepcji HIDS, eBPF i telemetrii.
