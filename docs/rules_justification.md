# Katalog reguł wykrywania z uzasadnieniem bezpieczeństwa (`docs/rules_justification.md`)

> Dokument przygotowany przez zespół Analityki Bezpieczeństwa (**Daryna Moiseieva**, **Tymon Mickiewicz**).

Poniższa tabela oraz szczegółowe opisy przedstawiają komplet **11 reguł detekcyjnych (`R001`–`R011`)** zaimplementowanych w pliku `config/rules.yaml`.

## 1. Zestawienie zbiorcze reguł

| ID | Nazwa reguły | Syscall | Poziom | MITRE ATT&CK | Główny cel ochrony |
|---|---|---|---|---|---|
| **R001** | Nieautoryzowany dostęp do `/etc/shadow` | `openat` | `CRITICAL` | `T1003.008` | Ochrona skrótów haseł przed wykradzeniem i łamaniem offline. |
| **R002** | Próba odczytu prywatnych kluczy SSH | `openat` | `HIGH` | `T1552.004` | Wykrycie kradzieży tożsamości kryptograficznej użytkownika/hosta. |
| **R003** | Modyfikacja krytycznej konfiguracji systemu | `openat` (`WRITE`) | `CRITICAL` | `T1098` | Ochrona `/etc/passwd`, `/etc/sudoers`, `/etc/crontab`, `/etc/ld.so.preload`. |
| **R004** | Dopisanie klucza do `authorized_keys` | `openat` (`WRITE`) | `HIGH` | `T1098.004` | Wykrycie ustanowienia trwałego tylnego wejścia (*persistence*) przez SSH. |
| **R005** | Powłoka uruchomiona przez usługę sieciową | `execve` | `CRITICAL` | `T1190` | Wykrycie eksploitacji aplikacji webowej (Web Shell / RCE). |
| **R006** | Polecenie Reverse Shell / wykonanie z sieci | `execve` | `CRITICAL` | `T1059.004` | Wykrycie wzorców `nc -e`, `/dev/tcp/`, `curl \| sh`, `base64 -d \| sh`. |
| **R007** | Uruchomienie pliku z `/tmp` lub `/dev/shm` | `execve` | `HIGH` | `T1204.002` | Wykrycie uruchomienia pobranego ładunku (*dropper*, *fileless* w RAM). |
| **R008** | Nadanie bitu specjalnego SUID/SGID | `chmod` / `fchmodat` | `CRITICAL` | `T1548.001` | Wykrycie tworzenia furtek pozwalających na eskalację uprawnień do `root`. |
| **R009** | Połączenie na podejrzany port C2 / Minera | `connect` | `HIGH` | `T1571` | Wykrycie komunikacji z serwerem C2 (np. porty `4444`, `1337`, `31337`). |
| **R010** | Połączenie sieciowe z procesu powłoki (`bash`) | `connect` | `CRITICAL` | `T1059.004` | Wykrycie zdalnej powłoki zestawianej wbudowanym `/dev/tcp` w `bash`. |
| **R011** | Nieuprawnione wywołanie `setuid(0)` | `setuid` | `HIGH` | `T1548` | Wykrycie lokalnych eksploitów próbujących przejąć UID 0 spoza `sudo`/`su`. |

---

## 2. Szczegółowe uzasadnienie i eliminacja fałszywych alarmów (*False Positives*)

### R001 — Nieautoryzowany dostęp do bazy haseł (`/etc/shadow`, `/etc/gshadow`)
- **Dlaczego to sygnał ataku:** Plik `/etc/shadow` przechowuje skróty haseł użytkowników. Zwykłe aplikacje (edytory, przeglądarki, interpretery Python/Perl, narzędzia `cat`/`head`) nigdy nie mają potrzeby go otwierać. Co istotne, sonda eBPF przechwytuje wywołanie `sys_enter_openat` **zanim** jądro odmówi dostępu (`EACCES`), dzięki czemu wykrywamy samą *próbę* rekonesansu podjętą przez nieuprzywilejowanego intruza.
- **Redukcja szumu:** Biała lista wyklucza systemowe demony uwierzytelniania (`sshd`, `sudo`, `su`, `passwd`, `login`, `unix_chkpwd`, `polkitd`, `systemd`).

### R002 — Próba odczytu prywatnych kluczy SSH (`id_rsa`, `id_ed25519`, `ssh_host_*`)
- **Dlaczego to sygnał ataku:** Po przejęciu konta użytkownika skrypty post-exploitation natychmiast przeszukują katalog `~/.ssh/` w celu ruchu bocznego (*lateral movement*) na inne serwery.
- **Redukcja szumu:** Dozwolone są wyłącznie procesy `ssh`, `sshd`, `ssh-agent`, `ssh-add`, `ssh-keygen`, `scp`, `sftp` oraz `git`.

### R003 — Modyfikacja krytycznej konfiguracji (`/etc/passwd`, `/etc/sudoers`, `/etc/crontab`, `/etc/ld.so.preload`)
- **Dlaczego to sygnał ataku:** Dopisanie konta z UID 0 do `/etc/passwd`, reguły `NOPASSWD` do `/etc/sudoers`, zadania cyklicznego do `/etc/crontab` lub złośliwej biblioteki do `/etc/ld.so.preload` (rootkit w przestrzeni użytkownika) to najgroźniejsze techniki utrwalenia dostępu.
- **Redukcja szumu:** Kluczowym warunkiem jest `access_mode: "WRITE"`. Normalne procesy tysiące razy dziennie otwierają `/etc/passwd` w trybie `READ`, ale zapis wykonują jedynie dedykowane narzędzia administracyjne (`useradd`, `usermod`, `vipw`, `visudo`, `dpkg`, `apt`), które znajdują się na białej liście.

### R004 — Modyfikacja pliku `authorized_keys`
- **Dlaczego to sygnał ataku:** Ciche dopisanie klucza publicznego atakującego umożliwia ponowne logowanie przez SSH nawet po zmianie hasła przez ofiarę.
- **Redukcja szumu:** Monitorowany wyłącznie tryb `WRITE` poza procesami `ssh-copy-id` i `sshd`.

### R005 — Uruchomienie powłoki lub narzędzia rekonesansu przez usługę sieciową
- **Dlaczego to sygnał ataku:** Drzewo procesów (`pcomm -> comm`) zdradza ataki typu *Remote Code Execution* (np. wstrzyknięcie poleceń w aplikacji PHP/Python/Node lub serwerze `nginx`/`apache2`). Proces `php-fpm` uruchamiający `whoami`, `id`, `bash` lub `nc` jest niemal pewnym wskaźnikiem włamania.

### R006 — Wykonanie polecenia Reverse Shell lub potoku `curl | bash`
- **Dlaczego to sygnał ataku:** Analiza pierwszych argumentów `execve` wykrywa jednoliniowe ładunki używane do przejęcia interaktywnej kontroli nad hostem lub bezplikowej instalacji złośliwego oprogramowania.

### R007 — Uruchomienie programu z `/tmp`, `/dev/shm` lub `/var/tmp`
- **Dlaczego to sygnał ataku:** Atakujący działający na koncie o niskich uprawnieniach nie może zapisać binariów w `/usr/bin`, więc umieszcza skompilowany eksploit lub koparkę w katalogu tymczasowym (często w `/dev/shm`, który znajduje się w pamięci RAM i nie zostawia śladów na dysku).

### R008 — Nadanie bitu SUID/SGID (`chmod +s`)
- **Dlaczego to sygnał ataku:** Plik wykonywalny należący do `root` z bitem SUID (`04000`) uruchamia się z prawami administratora niezależnie od tego, kto go wywoła. Nadanie tego bitu poza menedżerem pakietów (`dpkg`/`apt`) jest krytyczną anomalią.

### R009 i R010 — Anomalie sieciowe w wywołaniu `connect()`
- **R009 (Podejrzany port):** Wykrywa próby łączenia się ze standardowymi portami nasłuchu narzędzi atakujących (`4444` — domyślny port Metasploit Meterpreter, `1337`/`31337` — powłoki backdoor, `6667` — botnety IRC, `3333`/`14444` — protokół Stratum koparek kryptowalut).
- **R010 (Połączenie bezpośrednio z `bash`/`sh`):** Powłoka `bash` nie posiada funkcji klienta HTTP czy SSH — jedynym powodem, dla którego sam proces `bash` wywołuje `connect()`, jest użycie wbudowanego wirtualnego urządzenia `/dev/tcp/HOST/PORT`, powszechnie stosowanego do zestawiania *reverse shell* na systemach bez zainstalowanego `netcat`.

### R011 — Nieuprawnione wywołanie `setuid(0)`
- **Dlaczego to sygnał ataku:** Zwykły proces użytkownika (`UID >= 1000`) wywołujący `setuid(0)` (poza legalnymi binariami SUID takimi jak `sudo`, `su`, `pkexec`, `passwd`) świadczy o uruchomieniu eksploitu eskalacji uprawnień lub ukrytej tylnej furtki SUID.
