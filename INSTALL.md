# Instrukcja konfiguracji środowiska (`INSTALL.md`)

> Dokument przygotowany przez zespół DevOps (**Bartłomiej Paczesny**, **Kamil Kumszczyński**).  
> Wszystkie eksperymenty należy wykonywać **wyłącznie na maszynie wirtualnej**, nigdy na systemie używanym na co dzień.

---

## 1. Przygotowanie maszyny wirtualnej (VirtualBox + Ubuntu 24.04 LTS)

1. Pobierz i zainstaluj darmowy program **Oracle VirtualBox** ze strony `https://www.virtualbox.org/`.
2. Pobierz obraz instalacyjny **Ubuntu 24.04 LTS Desktop** (`.iso`) ze strony `https://ubuntu.com/download/desktop`.
3. Utwórz nową maszynę wirtualną o parametrach:
   - **Typ:** Linux / Ubuntu (64-bit)
   - **Procesory (vCPU):** minimum 2 rdzenie
   - **Pamięć RAM:** minimum 4096 MB (4 GB)
   - **Dysk wirtualny:** 20–25 GB (VDI, dynamicznie przydzielany)
4. Podłącz pobrany obraz `.iso` w ustawieniach napędu optycznego i zainstaluj system Ubuntu.
5. Po uruchomieniu systemu otwórz terminal (`Ctrl+Alt+T`) i zweryfikuj dostęp do internetu:
   ```bash
   sudo apt update
   ```

---

## 2. Ćwiczenia z zajęć wprowadzających (weryfikacja podsystemu eBPF)

Zainstaluj standardowe narzędzia BCC i nagłówki bieżącego jądra:
```bash
sudo apt install -y bpfcc-tools python3-bpfcc python3-yaml linux-headers-$(uname -r)
```

> **Uwaga dla Ubuntu 24.04:** Narzędzia z pakietu `bpfcc-tools` posiadają przyrostek `-bpfcc`.

1. **Obserwacja uruchamianych procesów (`execve`):**
   - Terminal 1: `sudo execsnoop-bpfcc`
   - Terminal 2: uruchom `ls`, `sleep 2`, `cat /etc/hostname` i obserwuj kolumny `PCOMM`, `PID`, `PPID` oraz `ARGS`.
2. **Obserwacja otwieranych plików (`openat`):**
   - Terminal 1: `sudo opensnoop-bpfcc`
   - Terminal 2: wykonaj `cat /etc/passwd` i zanotuj zaobserwowane wywołania w `dziennik.md`.

---

## 3. Instalacja i uruchomienie naszego prototypu HIDS

1. Pobierz repozytorium projektu do maszyny wirtualnej:
   ```bash
   git clone <URL_REPOZYTORIUM> ebpf-hids
   cd ebpf-hids
   ```
   *(Alternatywnie skopiuj folder projektu do VM i wykonaj `sed -i 's/\r$//' *.sh attacks/*.sh`, jeśli pliki były przenoszone z systemu Windows bez Git).*

2. Uruchom skrypt instalacyjny:
   ```bash
   chmod +x setup.sh
   ./setup.sh
   ```

3. Zweryfikuj poprawność silnika analizatora testami jednostkowymi:
   ```bash
   python3 -m unittest discover -s tests -v
   ```

4. Uruchom monitor na żywo w pierwszym oknie terminala:
   ```bash
   sudo ./run_hids.sh
   ```

5. W drugim oknie terminala uruchom bezpieczne symulacje ataków:
   ```bash
   ./attacks/run_all_attacks.sh
   ```

---

## 4. Rozwiązywanie najczęstszych problemów

| Objawy błędu | Przyczyna | Rozwiązanie |
|---|---|---|
| `ModuleNotFoundError: No module named 'bcc'` | Użyto wirtualnego środowiska `venv` zamiast systemowego Pythona lub brak pakietu `python3-bpfcc`. | Uruchamiaj kolektor przez `/usr/bin/python3` (`sudo ./run_hids.sh`) po instalacji `sudo apt install -y python3-bpfcc`. |
| `chdir(/lib/modules/.../build): No such file or directory` | Brak zainstalowanych nagłówków dla aktualnie uruchomionego jądra Linux. | Wykonaj `sudo apt install -y linux-headers-$(uname -r)` lub zrestartuj VM po aktualizacji jądra. |
| `Operation not permitted` przy ładowaniu BPF | Próba uruchomienia sondy eBPF bez uprawnień `root`. | Użyj `sudo ./run_hids.sh` (lub `./run_hids.sh --demo` do trybu odtwarzania). |
| `/usr/bin/env: ‘bash\r’: No such file or directory` | Pliki `.sh` mają windowsowe końce linii CRLF. | Wykonaj `sed -i 's/\r$//' *.sh attacks/*.sh`. |
