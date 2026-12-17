# Nexora 2.0 · instrukcja

## 1. Projekt

Rozpakuj paczkę na lokalnym dysku i uruchom **Nexora.exe**. Program działa z uprawnieniami zwykłego użytkownika.

- **Nowy** tworzy plik projektu `.nexora` dla obiektu. Nazwę obiektu podaj w polu nazwy, inaczej program użyje nazwy pliku.
- **Otwórz** wczytuje zapisany projekt. Projekt tylko do odczytu pozwala przeglądać historię. Aby dopisać nowy przegląd, wybierz **Zapisz kopię**.
- Wyniki skanu bez otwartego projektu zapiszesz przyciskiem **Zapisz projekt** (Ctrl+S).
- Plik z Nexory 1.x otwórz przez **Otwórz** i wybierz **Importuj do nowego projektu**. Oryginał pozostaje bez zmian.

Projekt nie jest szyfrowany przez program. Trzymaj go na dysku chronionym przez BitLocker i w folderze z ograniczonym dostępem. To samo dotyczy raportów.

## 2. Skan

1. Wybierz kartę sieciową podłączoną do badanej sieci. **Odśwież karty** odczytuje je ponownie, na przykład po podłączeniu kabla.
2. Sprawdź zakres. Domyślnie jest to podsieć karty. Możesz wpisać adresy, zakresy lub podsieci. Przy dużym zakresie program poprosi o potwierdzenie i pokaże szacowany czas.
3. Wybierz profil:
   - **OT bezpieczny**: 20 pakietów/s, 4 hosty naraz, 1 połączenie na host, porty typowe dla automatyki i CCTV.
   - **IT standard**: 200 pakietów/s, 32 hosty naraz, 4 połączenia na host, dodatkowe porty usług biurowych.
   - **Tylko pasywnie**: bez wysyłania pakietów.
4. Opcje:
   - Puste pole portów oznacza listę profilu.
   - **Sprawdzaj porty także na adresach bez odpowiedzi ARP/ICMP** pomaga przy hostach, które nie odpowiadają na ping.
   - **Odczyt SNMP** wysyła zapytania GET z podaną community (domyślnie `public`). Community nie trafia do projektu. Przełączniki z odczytem SNMP dostarczają danych do mapy L2.
   - **Zapytania do sterowników OT** są domyślnie wyłączone. Każde jest tylko do odczytu, ale starsze sterowniki mogą źle reagować na nietypowy ruch. Włączaj je po uzgodnieniu z właścicielem instalacji.
   - **Test wyjścia z tego portu** działa tylko w najbliższym skanie. Sprawdza, czy z gniazda, do którego jesteś podłączony, da się wyjść do internetu. Wysyła zapytanie DNS przez serwer DNS karty, połączenia TCP 443 do 1.1.1.1 i 9.9.9.9 oraz pakiety ICMP z rosnącym TTL do 8 skoków. Wynik to „Wyjście: jest”, „brak”, „tylko DNS” albo „nieustalone”. Systemy IDS mogą ten ruch zgłosić.
5. Naciśnij **Skanuj** (F5). Postęp, tempo pakietów i znalezione hosty widać na żywo. **Esc** zatrzymuje skan w ciągu sekundy i zachowuje wyniki częściowe. Odłączenie kabla przerywa skan.

### Skan przez VPN

Gdy łączysz się z siecią zdalnie, wybierz kartę VPN. Program rozpoznaje tunel po zachowaniu karty: łącze punkt-punkt (L2TP, PPTP, SSTP, IKEv2), adres /32, kartę bez ARP (WireGuard, OpenVPN) albo kartę klienta VPN bez bramy (np. GlobalProtect, AnyConnect, FortiClient). Domyślny zakres to sieć zdalna z tablicy tras tunelu. Hosty są wykrywane pingiem, a porty, usługi i SNMP działają tak samo jak w sieci lokalnej. Przez tunel nie widać adresów MAC ani urządzeń ogłaszających się przez WS-Discovery, SSDP i mDNS. Jeśli brama VPN blokuje ping, włącz **Sprawdzaj porty także na adresach bez odpowiedzi ARP/ICMP**.

Po zakończeniu skanu program dopasowuje hosty do poprzednich przeglądów i klasyfikuje je jako OT, CCTV, sieć lub IT na podstawie usług, producenta i odpowiedzi.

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

## 4. Hosty

Wyszukaj urządzenie (Ctrl+F) i kliknij wiersz. Panel hosta pokazuje adresy, producenta, usługi z opisem odpowiedzi, źródła danych i uzasadnienie klasyfikacji. Klasę i opis możesz poprawić ręcznie.

**Pełny skan TCP 1–65535** sprawdza wszystkie porty jednego hosta. Przycisk podaje szacowany czas dla wybranego profilu.

Ctrl+E eksportuje widoczne hosty do CSV (średnik, UTF-8 ze znacznikiem BOM).

## 5. Mapa

**L3** grupuje urządzenia według podsieci i pokazuje bramy. **L2** pokazuje połączenia między przełącznikami (LLDP, CDP) i urządzenia widoczne na portach (FDB). Połączenie potwierdzone przez obie strony LLDP jest oznaczone jako pewne. Sam wpis FDB wskazuje port, przez który widać adres, a po drodze może być kolejny przełącznik.

Jeśli żaden przełącznik nie odpowiedział na SNMP, mapa pokazuje komunikat „Mapa L2 niedostępna: brak odczytu SNMP z przełączników”. Włącz wtedy odczyt SNMP z właściwą community albo zaimportuj tablice przełącznika z pliku. Układ mapy może być warstwowy lub ręczny. **Przywróć układ** usuwa ręczne przesunięcia.

## 6. Przeglądy i raporty

W **Historii przeglądów** wybierz bieżący przegląd i przegląd do porównania. Karta zmian pokazuje nowe, zmienione, nieobecne i niesprawdzone urządzenia.

| Wynik | Jak go odczytać |
|---|---|
| Nowy | Brak dopasowania we wcześniejszych danych. |
| Zmieniony | Różnią się adresy, nazwy, usługi, model, firmware lub klasa. |
| Nie sprawdzono | Bieżący przegląd nie objął tego urządzenia. |
| Zniknął | Kompletny przegląd objął poprzedni adres i urządzenie nie odpowiedziało. Port, który zniknął, jest raportowany tylko wtedy, gdy skan go sprawdził. |

**Wzorzec obiektu**: zapisz wybrany przegląd jako wzorzec, zaznacz oczekiwane urządzenia i **Zapisz wybór**. **Przegląd według wzorca** pokazuje odstępstwa. Uzgodnioną zmianę zaakceptuj z uzasadnieniem. Powstaje nowa wersja wzorca, a poprzednie zostają w historii.

**Raporty**: wpisz wykonawcę i wybierz raport bieżącego przeglądu albo raport zmian między dwoma przeglądami. Każdy raport jest dostępny jako PDF, CSV i JSON.

## 7. Skróty

| Klawisz | Działanie |
|---|---|
| F5 | Skanuj |
| Esc | Zatrzymaj skan lub import, zamknij panel |
| Ctrl+1–4 | Skan, Hosty, Mapa, Przeglądy |
| Ctrl+F | Szukaj hosta |
| Ctrl+S | Zapisz projekt |
| Ctrl+E | Eksport hostów do CSV |
