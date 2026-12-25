# Wstępna lista reguł wykrywania podejrzanych zachowań (`reguly-wstepne.md`)

> Dokument opracowany na podstawie zajęć wprowadzających (Temat 3: *Wykrywanie podejrzanych zachowań systemu za pomocą eBPF*). Stanowił punkt wyjścia do zaprojektowania docelowej specyfikacji w pliku `config/rules.yaml`.

## 1. Wynik zespołowej burzy mózgów (zajęcia wprowadzające)

Podczas pierwszych eksperymentów z narzędziami `execsnoop-bpfcc` oraz `opensnoop-bpfcc` na maszynie wirtualnej Ubuntu 24.04 członkowie zespołu zebrali propozycje zachowań, które w normalnie działającym systemie nie powinny występować:

### Kategoria A: Podejrzany dostęp do plików (`openat`)
1. **Odczyt pliku `/etc/shadow` przez zwykły program użytkowy** (np. `cat`, `python3`, `nano`, przeglądarkę lub edytor tekstu) — *uzasadnienie:* skróty haseł mogą być odczytywane wyłącznie przez procesy uwierzytelniania (`login`, `sshd`, `sudo`, `passwd`).
2. **Odczyt prywatnych kluczy SSH (`~/.ssh/id_rsa`, `~/.ssh/id_ed25519`) przez programy inne niż `ssh`/`ssh-add`** — *uzasadnienie:* wskazuje na próbę kradzieży kluczy uwierzytelniających przez złośliwy skrypt.
3. **Otwieranie do zapisu plików `/etc/passwd`, `/etc/sudoers` lub `/etc/crontab`** — *uzasadnienie:* podczas obserwacji `opensnoop-bpfcc` zauważyliśmy, że wiele programów legalnie *czyta* `/etc/passwd` (tłumaczenie UID na nazwę użytkownika), ale niemal żaden nie otwiera go w trybie **zapisu** (`WRITE`). Rozróżnienie trybu `READ` i `WRITE` eliminuje fałszywe alarmy.
4. **Dopisanie klucza do `~/.ssh/authorized_keys`** — *uzasadnienie:* klasyczna metoda zostawienia sobie tylnej furtki (*persistence*) po włamaniu.

### Kategoria B: Podejrzane uruchamianie procesów (`execve`)
5. **Proces serwera WWW (`nginx`, `apache2`, `php-fpm`) uruchamiający powłokę `bash` lub `sh`** — *uzasadnienie:* serwer WWW powinien obsługiwać żądania HTTP, a nie tworzyć podprocesy powłoki (typowy objaw podatności RCE / Web Shell).
6. **Uruchamianie plików wykonywalnych bezpośrednio z `/tmp` lub `/dev/shm`** — *uzasadnienie:* katalogi tymczasowe są zapisywalne dla każdego konta w systemie, dlatego skrypty atakujące pobierają tam ładunki (*droppery*) i próbują je stamtąd wykonać.
7. **Wywołanie potokowe `curl ... | bash` lub `nc -e /bin/sh`** — *uzasadnienie:* bezplikowe uruchomienie kodu z internetu lub zestawienie zdalnej powłoki (*reverse shell*).

### Kategoria C: Podejrzana aktywność sieciowa (`connect`) oraz uprawnienia (`chmod`, `setuid`)
8. **Proces powłoki (`bash`, `sh`) nawiązujący połączenie sieciowe TCP** — *uzasadnienie:* sama powłoka nie komunikuje się przez sieć, chyba że atakujący używa przekierowania `/dev/tcp/IP/PORT`.
9. **Połączenie wychodzące na nietypowe porty (np. `4444`, `1337`, `31337`, `3333`)** — *uzasadnienie:* domyślne porty frameworków eksploitacyjnych (Metasploit), powłok `netcat` oraz puli koparek kryptowalut.
10. **Nadanie bitu SUID (`chmod +s`) na pliku wykonywalnym lub nieuprawnione wywołanie `setuid(0)`** — *uzasadnienie:* próba trwałego podniesienia uprawnień do konta `root`.

## 2. Ewolucja do wersji produkcyjnej (`config/rules.yaml`)

Wszystkie 10 powyższych koncepcji zostało sformalizowanych w postaci **11 reguł detekcyjnych (`R001`–`R011`)** z mapowaniem do matrycy **MITRE ATT&CK for Linux**, białymi listami legalnych procesów systemowych oraz deduplikacją zdarzeń w oknie 5 sekund.
