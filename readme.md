# Nexora Scan 2.2.2

Nexora Scan to przenośna aplikacja dla Windows x64 do inwentaryzacji sieci w obiektach przemysłowych i biurowych. Skanuje wybraną sieć z bezpiecznymi limitami, rozpoznaje urządzenia i usługi po ich odpowiedziach, rysuje mapę podsieci i połączeń między przełącznikami i porównuje kolejne przeglądy ze sobą. Wyniki zapisuje w jednym pliku projektu `.nexora` i eksportuje do PDF, CSV oraz JSON.

## Co zmieniło się w 2.2.2

- Widok **Sieć → Mapa** (dawniej „Połączenia L2”): po lewej kompaktowe bloki hostów do przeciągnięcia na mapę, układ automatyczny piramida lub gwiazda, przesuwanie myszą i przybliżanie kółkiem albo przyciskami. Połączenia można dodawać, edytować i usuwać, wpisać port fizyczny, gdy nie został wykryty, i oznaczyć typ ETH lub FO. Lista połączeń pod mapą eksportuje się do CSV.
- Karta hosta ma nowy układ: nagłówek z akcjami, **Opis**, **Porty i usługi** oraz **Połączenia** tego hosta.
- Lista hostów: kolumny dopasowują się do szerokości tabeli i mają minimalną szerokość, kolumna **Zmiana** stoi przed **Widziany**. Usunięto wbudowane zakładki filtrów, zostają filtry zapisane przez użytkownika.
- Terminal pokazuje wynik każdego zapytania OT, także brak odpowiedzi. Przycisk **Verbose** pokazuje lub ukrywa porty filtrowane i zamknięte usługi. Banery są czyszczone z sekwencji Telnet i ANSI. Dziennik terminala zapisuje się w projekcie i wraca po jego otwarciu.
- Test wyjścia do Internetu pokazuje publiczny adres IP, z którego wychodzi ruch.
- Hosty za VPN (L2TP i inne łącza punkt-punkt) są wykrywane pingiem z trzema próbami. Adresy MAC z tablic przełączników (ARP, LLDP) są łączone z hostami IP, więc po odczycie SNMP nie powstają duplikaty.
- Wszystkie klikalne elementy pokazują kursor dłoni. Usunięto przełącznik **Tylko nasłuch** i kartę importu z widoku Skan.

## Co zmieniło się w 2.2

- Przycisk **Skanuj** jest przed nazwą obiektu. Terminal pokazuje wyniki i podsumowanie każdego etapu.
- Profil **Własny** ma osobne ustawienia tempa, współbieżności, listy portów i nasłuchu. Listy OT zawężają zapytania do portów skanu. Przełączniki OT pozostają wyłączone po otwarciu projektu.
- W widoku **Sieć** można sortować i rozszerzać kolumny, rozwijać wiele kart hostów, sprawdzać historię urządzenia i zapisywać filtry w projekcie.
- Porty wpisane w polach zapytań OT są dopisywane do skanu TCP i UDP, a zapytanie trafia tylko na port otwarty w tym skanie.
- W karcie hosta przycisk **Sprawdź usługi OT na nierozpoznanych portach** wysyła wybrane zapytania tylko do odczytu, zawsze z limitami profilu OT.
- Filtry mają też wykluczone porty, nieustalone usługi i rodzaj urządzenia oraz nowe gotowe zakładki.
- W widoku **Przeglądy** wybierasz dowolną parę A i B. Eksport CSV tworzy archiwum ZIP z osobnymi tabelami. Ctrl+E w widoku Sieć zapisuje pojedynczy CSV z widocznymi hostami.

Projekty `.nexora` z wersji 2.1.0 nadal się otwierają.

## Wymagania

- Windows 10 lub 11, 64-bit.
- Konto zwykłego użytkownika. Program nie wymaga uprawnień administratora ani instalacji specjalnych sterowników.
- Karta sieciowa podłączona do badanej sieci.

## Uruchomienie

1. Rozpakuj `nexora-scan-portable.zip` do lokalnego folderu i porównaj sumę `nexora-scan.exe` z plikiem `SHA256SUMS.txt`.
2. Uruchom `nexora-scan.exe`. Wpisz nazwę obiektu w górnym pasku, w widoku **Skan** wybierz kartę sieciową, zakres i profil (OT, IT albo Własny), a potem naciśnij **Skanuj** (F5). Terminal w widoku Skan pokazuje na żywo każdą wykonywaną komendę.
3. Wyniki zobaczysz w widokach **Sieć** (lista hostów i mapa) i **Przeglądy**. Zapisz projekt (Ctrl+S), aby przy następnej wizycie porównać nowy przegląd z poprzednim.

Pełny opis pracy z programem znajduje się w [instrukcji](docs/instrukcja.md).

## Co robi skan

| Etap | Co jest wysyłane |
|---|---|
| Wykrywanie hostów | ARP w sieci lokalnej karty, ICMP echo (do 3 prób) do adresów za bramą i przez VPN. |
| Porty TCP | Połączenie TCP do portów z listy profilu lub z listy operatora, tylko na hostach, które odpowiedziały. Po zakończeniu jeden RST. |
| Rozpoznawanie usług | Odczyt powitania usługi, a potem do czterech krótkich zapytań na port (np. TLS, HTTP, RDP, SMB, RTSP). Zapytania do sterowników OT (Modbus, S7, OPC UA, IEC 104, DNP3, EtherNet/IP i inne) są tylko do odczytu i domyślnie wyłączone. |
| UDP | SNMP v2c (GET), NetBIOS, w profilu IT także DNS i NTP. WS-Discovery, SSDP i mDNS raz na skan, tylko w podsieci karty. |
| Mapa | Odczyt tablic IF-MIB, BRIDGE-MIB, Q-BRIDGE, LLDP-MIB i ARP (ipNetToMedia) z przełączników, które odpowiedziały na SNMP. |
| Test wyjścia | Po włączeniu aplikacja zapamiętuje wybór. Sprawdza DNS karty, DNS i TCP 443 do 1.1.1.1 i 9.9.9.9, TCP po rozwiązaniu nazw oraz trasę ICMP do 8 skoków. Publiczny adres wyjścia odczytuje zapytaniem DNS (OpenDNS `myip.opendns.com`, Akamai `whoami.akamai.net`). |

Każdy pakiet przechodzi przez ogranicznik tempa:

| Profil | Pakiety na sekundę | Hosty naraz | Połączenia na host |
|---|---|---|---|
| OT (domyślny) | 20 | 4 | 1 |
| IT | 200 | 32 | 4 |
| Własny | 1–100 | 1–32 | 1–4 |

Esc zatrzymuje skan w ciągu sekundy. Odłączenie kabla przerywa skan bez przełączania na inną kartę. Zakres ponad 1024 adresy wyświetla ostrzeżenie, a górny limit to 65 536 adresów.

## Bezpieczeństwo danych

- Plik projektu i raporty zawierają adresy, nazwy i szczegóły infrastruktury. Plik projektu nie jest szyfrowany przez program. Przechowuj projekty i raporty na dysku chronionym przez BitLocker (lub inne szyfrowanie całego dysku) i w folderze z ograniczonym dostępem.
- Community SNMP nie jest zapisywane w projekcie.
- Uruchamiaj skan tylko w sieci, na której badanie masz zgodę właściciela. Zapytania OT i test wyjścia włączaj wyłącznie po uzgodnieniu z właścicielem instalacji, bo systemy IDS mogą je zgłosić.

## Ograniczenia

- Brak odpowiedzi nie dowodzi braku urządzenia. Zapora może ukrywać host lub port.
- Połączenia wykrywane automatycznie wymagają odczytu SNMP z przełączników. Bez niego połączenia na mapie można zdefiniować ręcznie.
- Rozpoznawanie producenta po adresie MAC jest wskazówką, nie dowodem.
- Testy automatyczne działają na symulowanej sieci i na nagraniach odpowiedzi zbudowanych według specyfikacji protokołów. Zachowanie z konkretnymi urządzeniami trzeba potwierdzić w terenie.

## Budowanie

Instrukcja budowania i weryfikacji wersji przenośnej jest w [docs/build.md](docs/build.md). W skrócie:

```powershell
cargo test --locked
cargo build --release --locked
```

## Licencja

Copyright 2026 dYoxNow. Nexora Scan jest udostępniana na licencji [Apache License 2.0](LICENSE). Program jest dostarczany „tak jak jest”, bez żadnych gwarancji, a odpowiedzialność za skanowanie sieci spoczywa na osobie, która je uruchamia.

Archiwum przenośne zawiera wykaz składników `SBOM.cdx.json`, informacje o pochodzeniu `THIRD_PARTY_NOTICES.txt` oraz teksty licencji w folderze `LICENSES/`. Te same teksty można zapisać z **Ustawień** programu.
