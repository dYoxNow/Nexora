# Nexora Scan 2.2.1 · instrukcja

## 1. Projekt

Rozpakuj paczkę na lokalnym dysku i uruchom **nexora-scan.exe**. Program działa z uprawnieniami zwykłego użytkownika.

- Nazwę obiektu wpisujesz bezpośrednio w górnym pasku, w dowolnym widoku. Po pierwszym zapisie zmiana nazwy trafia do pliku projektu.
- Menu **Projekt** zawiera **Nowy projekt**, **Otwórz** i **Zapisz kopię**. Projekt tylko do odczytu pozwala przeglądać historię. Aby dopisać nowy przegląd, wybierz **Zapisz kopię**.
- Wyniki skanu bez otwartego projektu zapiszesz przyciskiem **Zapisz projekt** (Ctrl+S).
- Okna zapisu i otwierania startują w folderze **Dokumenty\nexora-scan** (folder Dokumenty w języku systemu, także przekierowany do OneDrive). Rozszerzenie pliku (`.nexora`, `.pdf`, `.csv`, `.zip`, `.json`) program dopisuje sam. Eksporty są dostępne dopiero po zapisaniu projektu na dysku. Ich nazwy mają postać „Review_Projekt_RRRR-MM-DD_GGMM” (także „Changes_…” i „Hosts_Projekt_Filtr_RRRR-MM-DD_GGMM”), z czasem przeglądu. Istniejący plik projektu nigdy nie jest nadpisywany.
- **Autozapis** jest dostępny po pierwszym zapisaniu projektu na dysk, wcześniej przełącznik jest wyszarzony. Gdy jest włączony, zmiany nazwy obiektu, opisów hostów i ustawień skanu zapisują się 1,5 s po ostatniej edycji oraz przy zamykaniu okna. Bez autozapisu zapisuje je **Zapisz** (Ctrl+S). Wyniki skanów zapisują się zawsze od razu.
- Plik z Nexory 1.x otwórz przez **Otwórz** i wybierz **Importuj do nowego projektu**. Oryginał pozostaje bez zmian.

Projekt nie jest szyfrowany przez program. Trzymaj go na dysku chronionym przez BitLocker i w folderze z ograniczonym dostępem. To samo dotyczy raportów.

## 2. Skan

1. Wybierz kartę sieciową podłączoną do badanej sieci. **Odśwież karty** odczytuje je ponownie, na przykład po podłączeniu kabla.
2. Sprawdź zakres. Domyślnie jest to podsieć karty. Przełącznik pod polem wybiera tryb: **Według maski** (adresy, zakresy lub podsieci, np. 10.20.0.0/24) albo **Według adresów od–do** (dwa pola, np. od 10.1.2.1 do 10.3.10.254; adres „od” nie może być wyższy niż „do”). Przy zakresie ponad 1024 adresów program pokazuje ostrzeżenie z szacowanym czasem, bez potrzeby potwierdzania. Twarde limity pozostają: najwyżej 65 536 adresów, a w sieci bez DHCP zakres mniejszy niż /16.
3. Wybierz profil:
   - **OT**: 20 pakietów/s, 4 hosty naraz, 1 połączenie na host, porty typowe dla automatyki i CCTV.
   - **IT**: 200 pakietów/s, 32 hosty naraz, 4 połączenia na host, dodatkowe porty usług biurowych.
   - **Własny** pozwala ustawić 1–100 pakietów/s, 1–32 hosty naraz i 1–4 połączenia na host. Wpisz od 1 do 4096 portów TCP, np. `22, 80, 443, 8000-8010`. Przyciski **Wczytaj OT** i **Wczytaj IT** kopiują ustawienia i porty. Przy wczytywaniu IT tempo zostaje ograniczone do 100 pakietów/s. Powyżej 20 pakietów/s korzystaj z profilu tylko w sieciach bez sterowników. Przełącznik **Tylko nasłuch** blokuje wysyłanie pakietów, także test wyjścia.
4. Opcje:
   - **Sprawdzaj porty także na adresach bez odpowiedzi ARP/ICMP** pomaga przy hostach, które nie odpowiadają na ping.
   - **Odczyt SNMP** wysyła zapytania GET z podaną community (domyślnie `public`). Community nie trafia do projektu. Przełączniki z odczytem SNMP dostarczają danych do mapy L2.
   - **Zapytania do sterowników OT** są widoczne od razu, ale każde jest domyślnie wyłączone. Każde jest tylko do odczytu, ale starsze sterowniki mogą źle reagować na nietypowy ruch. Włączaj je po uzgodnieniu z właścicielem instalacji. Puste pole przy usłudze oznacza wyłącznie domyślny port. Pola przyjmują liczby oddzielone przecinkami. Porty wpisane przy włączonej usłudze TCP są dopisywane do skanu portów (terminal pokazuje np. „32 portów TCP + 2 z zapytań OT”), a zapytanie idzie tylko na te z nich, które okazały się otwarte. Usługi UDP (DNP3, BACnet, FINS, KNX, CoAP) są odpytywane na każdym porcie z pola, wyłącznie na hostach, które odpowiedziały podczas wykrywania. Program zapamiętuje listy portów, ale wyłącza przełączniki OT po otwarciu projektu.
   - **Test wyjścia do Internetu** pozostaje włączony po skanie i ponownym uruchomieniu, jeśli go włączysz. Przed zmianą sieci sprawdź to ustawienie. Test sprawdza bramę, DNS karty, DNS i TCP 443 do 1.1.1.1 oraz 9.9.9.9, a także ścieżkę ICMP do 8 skoków. Karta rozwiązuje nazwy one.one.one.one i dns.quad9.net, po czym program sprawdza TCP 443 pod uzyskanymi publicznymi adresami IPv4. Bez bramy program ogranicza się do DNS karty. Szczegóły i czasy odpowiedzi znajdziesz w terminalu, w przeglądach i w raporcie. Systemy IDS mogą zgłosić ten ruch.
5. Naciśnij **Skanuj** w górnym pasku (F5). Pasek obok przycisku pokazuje postęp całego skanu, a terminal po lewej stronie widoku Skan wypisuje na żywo każdą komendę Nexory i jej wynik (wykryte hosty, porty, usługi, ostrzeżenia). **Kopiuj** zapisuje dziennik do schowka. **Esc** zatrzymuje skan w ciągu sekundy i zachowuje wyniki częściowe. Odłączenie kabla przerywa skan.

### Skan przez VPN

Gdy łączysz się z siecią zdalnie, wybierz kartę VPN. Program rozpoznaje tunel po zachowaniu karty: łącze punkt-punkt (L2TP, PPTP, SSTP, IKEv2), adres /32, kartę bez ARP (WireGuard, OpenVPN) albo kartę klienta VPN bez bramy (np. GlobalProtect, AnyConnect, FortiClient). Domyślny zakres to sieć zdalna z tablicy tras tunelu. Hosty są wykrywane pingiem, a porty, usługi i SNMP działają tak samo jak w sieci lokalnej. Przez tunel nie widać adresów MAC ani urządzeń ogłaszających się przez WS-Discovery, SSDP i mDNS. Jeśli brama VPN blokuje ping, włącz **Sprawdzaj porty także na adresach bez odpowiedzi ARP/ICMP**.

Po zakończeniu skanu program dopasowuje hosty do poprzednich przeglądów po MAC, a gdy MAC jest administrowany lokalnie, po parze IP i MAC. W trakcie skanu terminal pokazuje bieżącą akcję i pasek postępu, a dolny pasek fazę i procent.

## 3. Import z pliku

W widoku **Skan** w karcie **Import z pliku** wybierz sekcję dla tabel bez oznaczeń, a potem **Wybierz plik…**. Obsługiwane są CSV, XLSX, PCAP i PCAPNG do 128 MiB. Każdy plik tworzy osobny przegląd. **Esc** zatrzymuje import.

Pierwszy wiersz tabeli zawiera nazwy kolumn. W CSV możesz wskazać sekcję w każdym wierszu. Przykład w UTF-8:

```csv
section;ip;mac;name;prefix;gateway
arp;192.0.2.10;02:00:00:00:00:10;Panel;192.0.2.0/24;192.0.2.1
dhcp;192.0.2.11;02:00:00:00:00:11;Biuro;192.0.2.0/24;192.0.2.1
```

| Sekcja | Kolumny |
|---|---|
| `arp`, `dhcp` | `ip`, `mac`, `name`, `vendor`, `model`, `firmware`, `serial`, `os`, `vlan`, `gateway`, `prefix`. Dla usługi razem `port`, `proto` (`tcp` lub `udp`) i `state` (`open`, `closed`, `filtered`, dla UDP także `open_or_filtered`). |
| `if_mib` | `device`, `if_index`, `if_name`, `if_alias`, `port_mac`. |
| `bridge` | `device`, `bridge_port`, `if_index`. |
| `lldp`, `cdp` | `from`, `port_a`, `port_a_type`, `to`, `port_b`, `port_b_type`, `chassis_a_type`, `chassis_b_type`, `ttl` (sekundy). |
| `fdb` | `device`, `mac`, `bridge_port` lub `port`, `vlan`, `state` (`learned`, `dynamic` lub `3`). |

W kolumnie `at` możesz podać czas UTC w milisekundach od początku 1970 r. Nie umieszczaj w plikach haseł ani innych poufnych danych.

## 4. Sieć

Widok **Sieć** pokazuje listę hostów z wyszukiwarką (Ctrl+F).

Kliknij nagłówek, aby posortować kolumnę. Kolejne kliknięcie odwraca kierunek. Przeciągnij prawą krawędź nagłówka, aby zmienić szerokość. Dwuklik przywraca domyślną szerokość.

Kliknij wiersz, aby rozwinąć kartę hosta. Możesz otworzyć kilka kart naraz. W **Opisie** uzupełnisz nazwę, rolę, lokalizację, firmware, producenta, model i notatkę. Dane ręczne mają pierwszeństwo przed wykrytymi. **Porty** są pogrupowane według stanu. **Usługi** pokazują najpierw wyniki rozpoznane. Podpowiedź przy przycisku **Pełny skan TCP** podaje szacowany czas dla jednego hosta. Gdy host ma otwarte porty TCP bez rozpoznanej usługi, przycisk **Sprawdź usługi OT na nierozpoznanych portach** otwiera okno wyboru: porty są domyślnie zaznaczone, a protokoły OT wyłączone. Nexora Scan najpierw sprawdza, czy port jest nadal otwarty, a potem wysyła po jednym zapytaniu tylko do odczytu każdego wybranego protokołu, zawsze z limitami profilu OT (20 pakietów/s, 1 połączenie). Przebieg widać w terminalu. Rozpoznane usługi zapisują się w bieżącym przeglądzie ze źródłem „ręczne sprawdzenie OT”, a przy nierozpoznanych portach zostaje dopisek, jakie protokoły sprawdzono.

W **Historii** zobaczysz porównanie wybranych przeglądów oraz zdarzenia od najnowszego. Kolejne przeglądy bez zmian mają jeden wspólny wpis. Rozwiń **Skąd to wiemy**, aby sprawdzić źródła danych.

Otwórz **Filtry**, aby połączyć tekst, zmianę, otwarte porty, wykluczone porty, usługę, nieustalone usługi, producenta, rodzaj urządzenia, stan pól, podsieć, MAC i obecność w przeglądzie. Host musi spełniać wszystkie wybrane warunki. Przy portach wybierz **Dowolny z listy** lub **Wszystkie**. Pole **Bez portów** ukrywa hosty z którymkolwiek z podanych portów otwartym, np. 502 bez 23 to sterowniki Modbus bez Telnetu. **Nieustalone** pokazuje hosty z otwartym portem bez rozpoznanej usługi, czyli kandydatów do ręcznego sprawdzenia OT. Kliknij ✕ przy warunku, aby usunąć tylko ten warunek, albo **Wyczyść**, aby usunąć wszystkie.

Wybierz **Zapisz filtr…** i nadaj nazwę. Kliknij zakładkę, aby zastosować filtr. Liczba w nawiasie pokazuje liczbę pasujących hostów. Prawy przycisk myszy na własnej zakładce pozwala ją przemianować, nadpisać lub usunąć. Wbudowane zakładki są dostępne w każdym projekcie: Zmiany, Bez firmware, Zdalny dostęp, Sterowniki OT, Nieustalone usługi, Bez szyfrowania (21, 23, 80, 8080), Bez nazwy i MAC losowy.

Ctrl+E zapisuje tylko widoczne hosty w pojedynczym pliku CSV z nazwą filtra.

## 5. Połączenia L2

Gdy przegląd zawiera dane LLDP, CDP lub FDB, w widoku **Sieć** pojawia się przełącznik **Połączenia L2**. Pokazuje połączenia między przełącznikami (LLDP, CDP) i urządzenia widoczne na portach (FDB). Połączenie potwierdzone przez obie strony LLDP jest oznaczone jako pewne. Sam wpis FDB wskazuje port, przez który widać adres, a po drodze może być kolejny przełącznik.

Jeśli żaden przełącznik nie odpowiedział na SNMP, mapa pokazuje komunikat „Mapa L2 niedostępna: brak odczytu SNMP z przełączników”. Włącz wtedy odczyt SNMP z właściwą community albo zaimportuj tablice przełącznika z pliku. Układ mapy może być warstwowy lub ręczny. **Przywróć układ** usuwa ręczne przesunięcia.

## 6. Przeglądy i raporty

Nad historią wybierz **Przegląd A** i **Przegląd B**. Kliknięcie wiersza ustawia B, a **Porównaj** ustawia A. Przycisk ⇄ zamienia wybór. Jeżeli A jest późniejszy, program pokaże komunikat i przycisk **Zamień**. Zmiany zawsze liczone są od wcześniejszego do późniejszego przeglądu. Projekt zapamiętuje obie pozycje.

| Wynik | Jak go odczytać |
|---|---|
| Nowy | Brak dopasowania we wcześniejszych danych. |
| Zmieniony | Różnią się adresy, nazwy, usługi, model lub firmware. |
| Nie sprawdzono | Bieżący przegląd nie objął tego urządzenia. |
| Zniknął | Kompletny przegląd objął poprzedni adres i urządzenie nie odpowiedziało. Port, który zniknął, jest raportowany tylko wtedy, gdy skan go sprawdził. |


**Raporty**: wpisz wykonawcę i wybierz raport bieżącego przeglądu albo raport zmian między dwoma przeglądami. Każdy raport jest dostępny jako PDF, CSV (ZIP) i JSON. Archiwum zawiera `hosty.csv`, `porty.csv` i `meta.csv`, a raport zmian dodatkowo `zmiany.csv`. Każdy plik ma jeden nagłówek, separator średnik, kodowanie UTF-8 z BOM i zakończenia CRLF. Daty w tabelach są w formacie ISO 8601 z przesunięciem strefy. PDF ma zawsze układ pionowy A4: stronę tytułową (z logo firmy, jeśli je ustawisz w **Ustawienia → Logo firmy w raporcie**, PNG albo JPEG), a potem listę hostów z otwartymi portami albo listę zmian, z wyśrodkowaną stroną tytułową. Raport zawiera tylko porty otwarte. Przy każdym hoście są MAC, producent, model, firmware, rola, lokalizacja i notatka (wartości wpisane ręcznie mają pierwszeństwo). Te same pola są w raporcie zmian i w eksporcie CSV hostów.

**Zapamiętane ustawienia**: Nexora Scan zapisuje w `%APPDATA%\nexora-scan\ustawienia.json` ostatnią kartę sieciową, zakres, profil, porty, motyw, wykonawcę raportów i ostatni folder. Program pamięta też szerokości kolumn i stan testu wyjścia. Zapytania do sterowników OT są po każdym uruchomieniu wyłączone.

## 7. Skróty

| Klawisz | Działanie |
|---|---|
| F5 | Skanuj |
| Esc | Zatrzymaj skan lub import, zwiń karty hostów |
| Ctrl+1–3 | Skan, Sieć, Przeglądy |
| Ctrl+F | Szukaj hosta |
| Ctrl+S | Zapisz projekt lub niezapisane zmiany |
| Ctrl+E | Eksport hostów do CSV |
