# Nexora Scan 2.1 · instrukcja

## 1. Projekt

Rozpakuj paczkę na lokalnym dysku i uruchom **nexora-scan.exe**. Program działa z uprawnieniami zwykłego użytkownika.

- Nazwę obiektu wpisujesz bezpośrednio w górnym pasku, w dowolnym widoku. Po pierwszym zapisie zmiana nazwy trafia do pliku projektu.
- Menu **Projekt** zawiera **Nowy projekt**, **Otwórz** i **Zapisz kopię**. Projekt tylko do odczytu pozwala przeglądać historię. Aby dopisać nowy przegląd, wybierz **Zapisz kopię**.
- Wyniki skanu bez otwartego projektu zapiszesz przyciskiem **Zapisz projekt** (Ctrl+S).
- Okna zapisu i otwierania startują w folderze **Dokumenty\nexora-scan** (folder Dokumenty w języku systemu, także przekierowany do OneDrive). Rozszerzenie pliku (`.nexora`, `.pdf`, `.csv`, `.json`) program dopisuje sam. Eksporty są dostępne dopiero po zapisaniu projektu na dysku. Ich nazwy mają postać „Review_Projekt_RRRR-MM-DD_GGMM” (także „Changes_…” i „Hosts_…”), z czasem przeglądu. Istniejący plik projektu nigdy nie jest nadpisywany.
- **Autozapis** jest dostępny po pierwszym zapisaniu projektu na dysk, wcześniej przełącznik jest wyszarzony. Gdy jest włączony, zmiany nazwy obiektu, opisów hostów i ustawień skanu zapisują się 1,5 s po ostatniej edycji oraz przy zamykaniu okna. Bez autozapisu zapisuje je **Zapisz** (Ctrl+S). Wyniki skanów zapisują się zawsze od razu.
- Plik z Nexory 1.x otwórz przez **Otwórz** i wybierz **Importuj do nowego projektu**. Oryginał pozostaje bez zmian.

Projekt nie jest szyfrowany przez program. Trzymaj go na dysku chronionym przez BitLocker i w folderze z ograniczonym dostępem. To samo dotyczy raportów.

## 2. Skan

1. Wybierz kartę sieciową podłączoną do badanej sieci. **Odśwież karty** odczytuje je ponownie, na przykład po podłączeniu kabla.
2. Sprawdź zakres. Domyślnie jest to podsieć karty. Przełącznik pod polem wybiera tryb: **Według maski** (adresy, zakresy lub podsieci, np. 10.20.0.0/24) albo **Według adresów od–do** (dwa pola, np. od 10.1.2.1 do 10.3.10.254; adres „od” nie może być wyższy niż „do”). Przy zakresie ponad 1024 adresów program pokazuje ostrzeżenie z szacowanym czasem, bez potrzeby potwierdzania. Twarde limity pozostają: najwyżej 65 536 adresów, a w sieci bez DHCP zakres mniejszy niż /16.
3. Wybierz profil:
   - **OT**: 20 pakietów/s, 4 hosty naraz, 1 połączenie na host, porty typowe dla automatyki i CCTV.
   - **IT**: 200 pakietów/s, 32 hosty naraz, 4 połączenia na host, dodatkowe porty usług biurowych.
   - **Własny**: tempo jak OT, jak IT albo pasywnie (bez wysyłania pakietów) i własna lista portów TCP. Puste pole portów oznacza listę wybranego tempa.
4. Opcje:
   - **Sprawdzaj porty także na adresach bez odpowiedzi ARP/ICMP** pomaga przy hostach, które nie odpowiadają na ping.
   - **Odczyt SNMP** wysyła zapytania GET z podaną community (domyślnie `public`). Community nie trafia do projektu. Przełączniki z odczytem SNMP dostarczają danych do mapy L2.
   - **Zapytania do sterowników OT** są widoczne od razu, ale każde jest domyślnie wyłączone. Każde jest tylko do odczytu, ale starsze sterowniki mogą źle reagować na nietypowy ruch. Włączaj je po uzgodnieniu z właścicielem instalacji.
   - **Test wyjścia do Internetu** działa tylko w najbliższym skanie. Sprawdza, czy z gniazda, do którego jesteś podłączony, da się wyjść do internetu. Wysyła zapytanie DNS przez serwer DNS karty, połączenia TCP 443 do 1.1.1.1 i 9.9.9.9 oraz pakiety ICMP z rosnącym TTL do 8 skoków. Wynik to „Wyjście: jest”, „brak”, „tylko DNS” albo „nieustalone”. Systemy IDS mogą ten ruch zgłosić.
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

Kliknij wiersz, aby otworzyć panel hosta. W sekcji Opis możesz po skanie wpisać ręcznie producenta, model i firmware; ręczne wartości mają pierwszeństwo przed wykrytymi, trafiają do raportów i zostają w projekcie po kolejnych skanach. Panel pokazuje identyfikację, położenie w sieci, opis, historię i źródła danych, a na dole usługi: najpierw rozpoznane, potem otwarte porty bez rozpoznanej usługi. Zamknięte porty są tylko policzone. Szerokość panelu można zmieniać.

**Pełny skan TCP 1–65535** sprawdza wszystkie porty jednego hosta. Przycisk podaje szacowany czas dla wybranego profilu.

Ctrl+E eksportuje widoczne hosty do CSV (średnik, UTF-8 ze znacznikiem BOM).

## 5. Połączenia L2

Gdy przegląd zawiera dane LLDP, CDP lub FDB, w widoku **Sieć** pojawia się przełącznik **Połączenia L2**. Pokazuje połączenia między przełącznikami (LLDP, CDP) i urządzenia widoczne na portach (FDB). Połączenie potwierdzone przez obie strony LLDP jest oznaczone jako pewne. Sam wpis FDB wskazuje port, przez który widać adres, a po drodze może być kolejny przełącznik.

Jeśli żaden przełącznik nie odpowiedział na SNMP, mapa pokazuje komunikat „Mapa L2 niedostępna: brak odczytu SNMP z przełączników”. Włącz wtedy odczyt SNMP z właściwą community albo zaimportuj tablice przełącznika z pliku. Układ mapy może być warstwowy lub ręczny. **Przywróć układ** usuwa ręczne przesunięcia.

## 6. Przeglądy i raporty

W **Historii przeglądów** wybierz bieżący przegląd i przegląd do porównania. Karta zmian pokazuje nowe, zmienione, nieobecne i niesprawdzone urządzenia.

| Wynik | Jak go odczytać |
|---|---|
| Nowy | Brak dopasowania we wcześniejszych danych. |
| Zmieniony | Różnią się adresy, nazwy, usługi, model lub firmware. |
| Nie sprawdzono | Bieżący przegląd nie objął tego urządzenia. |
| Zniknął | Kompletny przegląd objął poprzedni adres i urządzenie nie odpowiedziało. Port, który zniknął, jest raportowany tylko wtedy, gdy skan go sprawdził. |


**Raporty**: wpisz wykonawcę i wybierz raport bieżącego przeglądu albo raport zmian między dwoma przeglądami. Każdy raport jest dostępny jako PDF, CSV i JSON. PDF ma zawsze układ pionowy A4: stronę tytułową (z logo firmy, jeśli je ustawisz w **Ustawienia → Logo firmy w raporcie**, PNG albo JPEG), a potem listę hostów z otwartymi portami albo listę zmian, z wyśrodkowaną stroną tytułową. Raport zawiera tylko porty otwarte. Przy każdym hoście są MAC, producent, model, firmware, rola, lokalizacja i notatka (wartości wpisane ręcznie mają pierwszeństwo). Te same pola są w raporcie zmian i w eksporcie CSV hostów.

**Zapamiętane ustawienia**: Nexora Scan zapisuje w `%APPDATA%\nexora-scan\ustawienia.json` ostatnią kartę sieciową, zakres, profil, porty, motyw, wykonawcę raportów i ostatni folder. Zapytania do sterowników OT i test wyjścia do Internetu nie są zapisywane i po każdym uruchomieniu są wyłączone.

## 7. Skróty

| Klawisz | Działanie |
|---|---|
| F5 | Skanuj |
| Esc | Zatrzymaj skan lub import, zamknij panel |
| Ctrl+1–3 | Skan, Sieć, Przeglądy |
| Ctrl+F | Szukaj hosta |
| Ctrl+S | Zapisz projekt lub niezapisane zmiany |
| Ctrl+E | Eksport hostów do CSV |
