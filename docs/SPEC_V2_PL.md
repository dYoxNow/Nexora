# Nexora 2.0: uproszczenie do narzędzia rozpoznania sieci

Dec 16, 2026 · @Jan

## Diagnoza: Nexora jest dziś systemem dokumentacji KSC dla farm PV, a nie skanerem sieci

Rekomendacja: odchudzić kod o około 55–60% i dodać brakujący element, czyli aktywne, bezpieczne dla OT rozpoznanie. Stan na commit `6e705bc` (P63, 1.0.0-rc.1).

**Skala.** 57 728 linii Rust, z czego 29 163 (50%) to warstwa UI. Do tego 58 typów rekordów w `catalog::SECTIONS`, 18 szablonów raportów (`reports::Kind`), 63 kontrolki KSC (`assets/controls.tsv`), 336 pól (`assets/fields.tsv`), 5 profili audytu i 10 widoków mapy.

| Moduł | Linie | Co robi dziś | Związek z celem |
| --- | --- | --- | --- |
| `src/desktop` | 29 163 | 9 stron, 7 zakładek audytu, edytory, biblioteka raportów, transfer, integracje | Częściowy |
| `src/audit` | 5 000 | Reguły KSC, ryzyko 5×5, checklisty PV, wnioski O&M, perymetr routera | Mały |
| `src/sources` | 4 490 | Import Nmap XML, CSV/XLSX, konfiguracje 6 producentów, PCAP, obserwacja katalogu | Duży |
| `src/reports` | 4 352 | 18 raportów, własny PDF, druk GDI, archiwum rewizji | Mały (wystarczą 2–3) |
| `src/storage` | 3 876 | SQLite, szyfrowanie Argon2+XChaCha, autozapis, odzyskiwanie, pakiety podpisane Ed25519 | Częściowy |
| `src/system` | 3 741 | IP Helper, liczniki, Pktmon, wykrywanie Nmap, test HTTPS, druk | Duży |
| `src/topology` | 2 460 | Graf dowodów, FDB/LLDP, 10 projekcji, układy | Duży |
| `src/demo.rs` | 1 151 | Projekt DEMO farmy PV 5 MW | Brak |
| `src/vpn.rs` | 519 | Klasyfikacja tuneli VPN laptopa | Mały |

**Główny problem funkcjonalny.** Specyfikacja §1 zabrania wysyłania jakiegokolwiek pakietu do sieci. Aplikacja nie skanuje, nie pinguje i nie nasłuchuje LLDP bez UAC. W terenie, bez eksportów ze switchy i bez Nmapa, technik widzi tylko ARP cache i tablice tras własnego laptopa. To odwrotność narzędzia do rozpoznania.

**Rozrost zakresu.** Większość kodu obsługuje dokumentację zgodności: podmioty, usługi, kwalifikację KSC, zasoby publiczne, retencję dokumentów, wyjątki, wymagania organizacji, cykl życia, gwarancje, zadania, raporty inwestorskie z pseudonimizacją. To narzędzie do zarządzania i ewidencji, którego Jan nie chce.

**Czytelność UI.** Interfejs pokazuje wewnętrzne pojęcia modelu (domena, migawka, rewizja, siła dowodu, przedział). Czcionka `Monospace` jest zmapowana na proporcjonalną Lato (`desktop/skin.rs:102`), więc kolumny IP i MAC się nie wyrównują. Stały znacznik Nmap zajmuje nagłówek nawet bez Nmapa.

**Higiena repozytorium.** 80 MB binariów w `downloads/`, 213 KB dokumentacji w `docs/`, 116 KB raportów odbioru, 40 skryptów PowerShell i ok. 60 walidatorów Python. Większość dotyczy usuwanych funkcji.

## Docelowy zakres: podręczny skaner i analizator sieci dla technika

Nexora 2.0 odpowiada na trzy pytania: co jest w tej sieci, jak to jest połączone i co się zmieniło od poprzedniego przeglądu. Wszystko inne wypada.

**Użytkownik.** Technik, automatyk lub administrator z laptopem Windows, podłączony do dowolnego portu sieci IT, OT lub CCTV obiektu infrastruktury krytycznej. Ma 15–60 minut i często nie ma dokumentacji ani eksportów ze switchy.

**Pięć funkcji produktu.**

1. **Kontekst stanowiska.** Wybór karty sieciowej, jej adres, brama, DNS, VLAN z ramek, sąsiad LLDP/CDP (port switcha, do którego wpięto laptop).
2. **Odkrywanie hostów.** Pasywne (ARP cache, nasłuch ARP/LLDP/CDP/mDNS/SSDP/DHCP) oraz aktywne bezpieczne (ARP sweep, ICMP, TCP connect na krótkiej liście, zapytania identyfikujące) z limitem tempa.
3. **Identyfikacja.** Producent z OUI, klasa urządzenia (IT, OT, CCTV, sieciowe) na podstawie otwartych portów i odpowiedzi protokołów, model i firmware gdy urządzenie samo je zgłasza (SNMP sysDescr, ONVIF, Modbus Device ID, nagłówek HTTP).
4. **Mapa i tabela.** Tabela hostów jako widok główny, mapa L2/L3 jako drugi widok. Topologia L2 z odczytu SNMP przełączników (LLDP, FDB). Import CSV ze switchy i PCAP jako dodatkowe źródła.
5. **Przegląd okresowy.** Zapis skanu jako migawki, porównanie z poprzednią (nowe, zniknięte, zmienione porty, zmiana IP–MAC, nowy firmware), raport PDF/CSV z jednym przyciskiem.

**Poza zakresem (jawnie).** Zarządzanie i konfiguracja urządzeń, logowanie się na urządzenia, testy podatności i exploity, zgodność KSC/NIS2, ocena ryzyka, checklisty odbiorowe, zadania i Kanban, ewidencja majątku, gwarancje i EOL, dokumentacja PV, raporty inwestorskie, podpisane pakiety aktualizacji reguł, test HTTPS do Internetu, analiza tuneli VPN.

**Zasada bezpieczeństwa OT (wiążąca, nadrzędna nad innymi sekcjami).** Domyślny profil to „OT bezpieczny” i jest to skan aktywny. Wysyła: ARP, ICMP echo, TCP connect do listy podstawowej portów oraz sondy z poziomu *Pasywna* i *Bezpieczna* z katalogu usług (baner, TLS, HTTP GET, SNMP v2c GET z `public`, ONVIF/WS-Discovery, SSDP, mDNS, NetBIOS, RTSP OPTIONS). Limity: 20 pakietów/s na cały skan, 4 hosty równolegle, max 1 połączenie TCP na host. Sondy poziomu *OT-opcja* (Modbus, S7, MMS, OPC UA, IEC 104, DNP3, ENIP, BACnet, FINS, Fox, KNX, CoAP) są domyślnie wyłączone, każda osobnym przełącznikiem z ostrzeżeniem. Test wyjścia do Internetu jest domyślnie wyłączony. Profil „Tylko pasywnie” istnieje jako opcja, nie jako domyślny. Stara specyfikacja `docs/SPEC_PL.md` (zakaz wysyłania pakietów) nie obowiązuje.

## Co zostaje, co upraszczamy, co usuwamy

Z 30 obszarów funkcjonalnych zostaje lub jest upraszczanych 14, usuwamy 15, jeden jest nowy (aktywny skan). Kolumna „Pliki” wskazuje Codexowi punkty wejścia.

| Obszar | Pliki | Decyzja | Uzasadnienie i zakres po zmianie |
| --- | --- | --- | --- |
| Odczyt Windows: karty, ARP/NDP, trasy, gniazda | `system/net.rs`, `system/scope.rs` | Zostaje | Rdzeń kontekstu stanowiska. Bez zmian logiki, tylko nowy model wyniku. |
| Selektor kart sieciowych | `desktop/run.rs`, `desktop/dashboard.rs` | Upraszczamy | Jeden skan = jedna karta. Lista z typem i stanem, domyślnie aktywny Ethernet. Bez zapamiętywania per GUID i projekt. |
| Liczniki interfejsu (bit/s, błędy, odrzuty) | `system/mod.rs`, `audit/operations.rs` | Upraszczamy | Tylko mały wykres w panelu stanowiska podczas skanu. Bez wniosków O&M. |
| Pomocnik Pktmon (UAC) | `system/pktmon/*` | Upraszczamy | Tylko pasywny nasłuch LLDP/CDP/ARP/DHCP/VLAN przez 60 s. Opcjonalny, po odmowie UAC skan działa dalej. |
| Aktywny skan bezpieczny dla OT | nowy `src/scan/*` | Nowe | ARP, ICMP, TCP connect, sondy identyfikujące. Szczegóły w sekcji o module aktywnym. |
| Import Nmap XML | `sources/xml.rs` | Usuwamy | Decyzja Jana: aplikacja w pełni samowystarczalna, bez importu wyników Nmapa. |
| Wykrywanie instalacji Nmap i stały znacznik w nagłówku | `system/nmap.rs`, `desktop/dashboard.rs:80-190` | Usuwamy | Import XML nie wymaga instalacji. Znacznik zajmuje miejsce i myli. |
| Import tabel ARP/LLDP/FDB/DHCP z CSV/XLSX | `sources/tables.rs`, `sources/feed.rs` | Upraszczamy | Zostają tylko sekcje arp, lldp, cdp, fdb, dhcp, if\_mib, bridge. Bez obserwacji folderu i kwarantanny. |
| PCAP/PCAPNG offline | `sources/capture.rs` | Upraszczamy | Tylko odkrywanie: MAC, IP, LLDP/CDP, VLAN, wykryte protokoły OT. Bez szeregów czasowych i wniosków. |
| Parsery konfiguracji 6 producentów | `sources/config.rs`, `sources/config/*` | Usuwamy | Audyt konfiguracji to zarządzanie, nie rozpoznanie. |
| Graf topologii (LLDP, FDB, LAG, STP) | `topology/*` | Upraszczamy | Zostaje logika LLDP/FDB i zakaz fałszywych kabli. Z 10 projekcji zostają 2: L2 i L3. |
| Układy mapy | `topology/layout*` | Upraszczamy | Zostaje układ warstwowy według podsieci i ręczne przypinanie. |
| Porównanie migawek | `audit/changes.rs` | Zostaje | Rdzeń przeglądów okresowych. Uprościć do różnic host, port, IP–MAC, producent, firmware. |
| Rejestr urządzeń (Asset) | `domain.rs`, `catalog.rs`, `desktop/edit.rs`, `desktop/inventory.rs` | Upraszczamy | Host z polami wykrytymi plus 4 ręczne: nazwa, rola, lokalizacja, notatka. Bez 336 pól, historii autorów, edycji seryjnej i importu zwrotnego. |
| Raporty | `reports/*`, `desktop/library*`, `desktop/exports*` | Upraszczamy | Z 18 szablonów zostają 2: „Przegląd sieci” i „Zmiany od poprzedniego przeglądu”, plus CSV i JSON. Bez rewizji, zatwierdzania i biblioteki. |
| Reguły KSC, wymagania, wzorce, wyjątki, dowody spełnienia | `audit/rules.rs`, `assets/controls.tsv`, sekcje `jurisdiction` … `coverage` | Usuwamy | Zgodność prawna jest poza celem narzędzia. |
| Ryzyko 5×5 i metryki pokrycia | `audit/metrics.rs` | Usuwamy | Poza celem. |
| Checklisty PV, zadania, Kanban | `audit/templates.rs`, `assets/checklists.tsv` | Usuwamy | Funkcje zarządcze. |
| Perymetr routera, karta „Internet”, test HTTPS | `audit/perimeter.rs`, `system/online*` | Usuwamy | Wymagają konfiguracji routera albo ruchu do Internetu. Poza celem. |
| Analiza tuneli VPN | `vpn.rs`, `desktop/run/tunnels.rs`, `desktop/audits/network/tunnels.rs` | Usuwamy | VPN to tylko typ karty w selektorze. |
| Podmioty, usługi, systemy, zasoby publiczne, retencja dokumentów | sekcje `entity`, `service`, `system`, `public`, `document` | Usuwamy | Ewidencja organizacyjna KSC. |
| Szyfrowanie projektu, blokada, VirtualLock | `storage/crypto.rs`, `desktop/password.rs`, `system/locked.rs` | Usuwamy | Decyzja Jana: usuwamy. Ochronę pliku zapewnia BitLocker na laptopie; instrukcja ma to wymagać. Plik zaszyfrowany z 1.x: tylko komunikat. |
| Transfer częściowy, scalanie projektów, konflikty | `storage/exchange.rs`, `desktop/transfer*` | Usuwamy | Plik projektu kopiuje się w całości. |
| Podpisane pakiety aktualizacji reguł | `storage/pack.rs`, `examples/sign-pack.rs` | Usuwamy | Bez reguł nie ma czego aktualizować. |
| Druk GDI i podgląd stron | `system/printing.rs`, `desktop/library/reader.rs` | Usuwamy | PDF otwierany w systemowej przeglądarce wystarcza. |
| Autozapis i odzyskiwanie | `storage/session.rs`, `storage/recover.rs`, `desktop/workspace.rs` | Upraszczamy | Zapis transakcyjny SQLite po każdym skanie i edycji. Bez rotacji kopii i folderu Dokumentacja\_OT. |
| Tryby odbiorowe wbudowane w EXE | `desktop/probe*`, `storage/trial.rs`, `batch/*`, flagi `--verify-*` | Usuwamy | Testy przenieść do `cargo test`. EXE ma tylko tryb GUI, `--scan` z CLI oraz dwie flagi kontrolne wywoływane przez `Test-Binary.ps1` przy każdym buildzie: `--verify-runtime` i `--verify-licenses`. |
| Projekt DEMO | `demo.rs` | Upraszczamy | Mała sieć generyczna: 1 router, 2 switche, 6 serwerów i stacji IT, 8 urządzeń OT, NVR i 10 kamer, 2 migawki. |
| Załączniki i zdjęcia | `Attachment`, sekcje `attachment`, `cable` | Usuwamy | Narzędzie nie jest repozytorium dowodów. |
| Artefakty repozytorium | `downloads/`, `validation/`, `scripts/Test-*`, `TEST_REPORT.md`, `RELEASE_CHECKLIST.md`, `docs/KSC_PL.md` i podobne | Usuwamy | Binaria do GitHub Releases. Raporty odbioru do archiwum w osobnej gałęzi. |

Szacunek po zmianach: 22–26 tys. linii Rust (z 57,7 tys.), 9–11 zależności mniej w `Cargo.toml` (`argon2`, `chacha20poly1305`, `ed25519-dalek`, `ring`, `rustls`, `rustls-native-certs`, `httparse`, `calamine` jeśli XLSX odpada, `image`, `zip`, `base64`).

## Architektura docelowa: jeden przepływ od źródła do raportu

Modularny monolit w Rust zostaje, ale z 9 modułów najwyższego poziomu robi się 7 prostszych: `system` (Win32), `scan`, `sources`, `correlate` + `classify`, `topology`, `store` + `diff`, `reports`, `ui`. Jedyne `unsafe` zostaje w `system`.

*Diagram: Cztery źródła zasilają jeden model hosta (Architektura Nexora 2.0 · 4 źródła, 3 etapy, 3 wyjścia)*

Każde źródło produkuje te same `Observation`; korelacja łączy je w hosty, a UI i raporty czytają wyłącznie z magazynu.

### Model danych (SQLite, schemat 3)

| Tabela | Kluczowe kolumny | Uwagi |
| --- | --- | --- |
| `meta` | `key`, `value` | Nazwa obiektu, wersja aplikacji, `user_version = 3` |
| `scan` | `id`, `started`, `finished`, `iface_guid`, `iface_name`, `local_ip`, `ranges`, `profile`, `flags`, `status` | `status`: complete, stopped, interrupted, import |
| `host` | `id` (UUID), `first_seen`, `last_seen`, `class`, `class_reason`, `label`, `role`, `location`, `note` | Tożsamość trwała między przeglądami; ostatnie 4 pola ręczne |
| `observation` | `scan_id`, `host_id`, `source`, `key`, `value`, `at` | `key`: ip, mac, name, vendor, model, firmware, serial, os, vlan |
| `service` | `scan_id`, `host_id`, `proto`, `port`, `state`, `name`, `banner`, `at` | `state`: open, closed, filtered, open\_or\_filtered. Ten ostatni oznacza UDP bez odpowiedzi; przy migracji projektów 1.x stan `open\|filtered` przechodzi na niego 1:1, bez zgadywania |
| `link` | `scan_id`, `a_host`, `a_port`, `b_host`, `b_port`, `kind`, `confidence` | `kind`: lldp, cdp, fdb, segment; `confidence`: confirmed, probable, undetermined |
| `import` | `id`, `scan_id`, `name`, `kind`, `sha256`, `imported` | Import pliku tworzy własny `scan` ze statusem import |

Z dzisiejszego `domain.rs` znikają `Register` z 58 sekcjami `Record`, `Attachment`, `Stamp`, `Update`, `ReportRef`, pola `design`/`approved` w `Asset` oraz `Profile` z 5 wariantami.

## Aktywny skan: własny kod, bez Nmapa i bez Npcapa

Nexora skanuje wyłącznie API Windows dostępnymi bez uprawnień administratora i bez sterowników. Nmap nie jest wbudowany, bo jego redystrybucja w produkcie wymaga płatnej licencji OEM ([NPSL](https://nmap.org/npsl/), [Nmap OEM](https://nmap.org/oem/)); to samo dotyczy Npcap ([Npcap OEM](https://npcap.com/oem/internal)). Import wyników Nmapa jest usunięty: aplikacja jest w pełni samowystarczalna.

### Techniki i API

| Etap | Technika | API Windows | Admin | Wynik |
| --- | --- | --- | --- | --- |
| 1. Kontekst | Odczyt karty, tras, ARP cache | `GetAdaptersAddresses`, `GetIpForwardTable2`, `GetIpNetTable2` (już w `system/net.rs`) | Nie | Podsieć do skanu, brama, DNS |
| 2. Odkrywanie L2 | ARP request do każdego IP podsieci | `ResolveIpNetEntry2` lub `SendARP` | Nie | IP + MAC, także hostów blokujących ICMP |
| 3. Odkrywanie L3 | ICMP echo (dla podsieci zdalnych za routerem) | `IcmpSendEcho2Ex` / `Icmp6SendEcho2` | Nie | Osiągalność, TTL (wskazówka systemu) |
| 4. Porty | TCP connect z krótkim timeoutem | `socket2` non-blocking connect | Nie | open / closed / filtered (brak odpowiedzi TCP); dla UDP open\_or\_filtered |
| 5. Identyfikacja | Zapytania protokołów (lista niżej) | UDP i TCP przez `socket2` | Nie | Producent, model, firmware, nazwa |
| 6. Nasłuch (opcja) | LLDP, CDP, ARP, DHCP, tag VLAN przez 60 s | istniejący pomocnik Pktmon | Tak (UAC) | Port switcha laptopa, VLAN, ciche hosty |

### Profile skanu

| Profil | Domyślny | Pakiety/s (całość) | Równoległe hosty | Porty TCP | Sondy identyfikujące |
| --- | --- | --- | --- | --- | --- |
| OT bezpieczny | Tak | 20 | 4, max 1 połączenie na host | ok. 30 portów z listy podstawowej | SNMP, ONVIF, SSDP, mDNS, NetBIOS, HTTP(S) nagłówek |
| IT standard | Nie | 200 | 32, max 4 na host | ok. 100 portów | Jak wyżej + SMB/RDP banner |
| Tylko pasywnie | Nie | 0 (nic nie wysyła) | – | – | – |

Lista podstawowa portów (stała w kodzie, edytowalna w ustawieniach): 21, 22, 23, 80, 102 (S7), 443, 502 (Modbus), 554 (RTSP), 1883, 2404 (IEC 104), 3389, 4840 (OPC UA), 5900, 8000, 8080, 8443, 20000 (DNP3), 44818 (EtherNet/IP), 47808/udp (BACnet), 161/udp (SNMP), 3702/udp (WS-Discovery), 1900/udp (SSDP), 5353/udp (mDNS), 137/udp (NetBIOS).

### Sondy identyfikujące

- **SNMP v2c GET** `sysDescr`, `sysObjectID`, `sysName` z community `public`, włączane przełącznikiem (domyślnie włączone, jeden pakiet na host). Użytkownik może podać własne community lub SNMPv3 tylko do odczytu; nie zapisujemy go w projekcie.
- **ONVIF WS-Discovery** (multicast 239.255.255.250:3702) dla kamer i NVR: model, producent, adres usługi.
- **SSDP M-SEARCH** i **mDNS** dla kamer, drukarek, IoT.
- **HTTP GET /** z limitem 8 KB: nagłówek `Server`, `<title>`, certyfikat TLS (CN, wystawca, ważność) bez logowania.
- **Zapytania OT, domyślnie wyłączone, każde osobno:** Modbus TCP funkcja 43/14 (Read Device Identification), S7 SZL ID (tylko odczyt), EtherNet/IP ListIdentity, BACnet Who-Is. Przy włączeniu UI pokazuje ostrzeżenie, że starsze sterowniki mogą źle reagować.

### Zakazy (twarde, testowane)

- Brak zapisów: żadnej funkcji Modbus innej niż 43/14, żadnego SNMP SET, żadnych żądań HTTP poza GET bez ciała.
- Brak logowania, brak prób haseł domyślnych, brak skryptowów podatności.
- Brak skanu poza zakresem zatwierdzonym na ekranie startu skanu; domyślnie tylko podsieć wybranej karty, max /22 (1024 adresy) bez dodatkowego potwierdzenia.
- Brak ruchu przez inną kartę niż wybrana: gniazda wiązane do adresu źródłowego karty, ICMP przez `IcmpSendEcho2Ex` z `SourceAddress`.
- Przycisk „Zatrzymaj” przerywa wysyłanie w ciągu 1 s.

### Usługi na dowolnym porcie, także zmienionym

Usługę rozpoznajemy po odpowiedzi, nigdy po samym numerze portu. Dzięki temu OPC UA przeniesione z 4840 na inny port, DNP3 poza 20000 czy panel HTTP na 8888 są rozpoznane tak samo.

**Które porty sprawdzamy (tryb wybierany przed skanem):**

| Tryb | Zakres | Czas na 1 host w profilu OT (20 pakietów/s) | Kiedy |
| --- | --- | --- | --- |
| Lista podstawowa | ok. 150 portów IT/OT/CCTV, z alternatywnymi (4840–4843, 48010, 502, 503, 1502, 2404, 20000, 102, 44818, 2222, 34962–34964, 47808, 9600, 1911, 554, 8000, 8554, 37777, 34567) | ok. 8 s | Każdy skan |
| Lista z wzorca obiektu | Porty oczekiwane dla danego hosta + lista podstawowa | ok. 10 s | Przegląd okresowy |
| Pełny TCP 1–65535 | Wszystkie porty | ok. 55 min (5,5 min w profilu IT) | Tylko dla zaznaczonych hostów, z potwierdzeniem i szacowanym czasem |

**Rozpoznanie każdego otwartego portu TCP (kolejno, stop na pierwszym trafieniu, max 4 próby na port):**

1. Czekaj 2 s na baner serwera bez wysyłania czegokolwiek (SSH, FTP, Telnet, SMTP, VNC `RFB`, wiele urządzeń przemysłowych).
2. TLS ClientHello: jeśli odpowie, zapisz certyfikat (CN, wystawca, ważność), potem HTTP w TLS.
3. HTTP `GET /` z limitem 8 KB: nagłówek `Server`, `<title>`.
4. Tylko przy włączonych sondach OT, w kolejności podpowiedzianej numerem portu: OPC UA `HEL` (wiadomość powitalna, serwer odpowiada `ACK` lub `ERR`), Modbus 43/14, IEC 104 `TESTFR act`, DNP3 „Request Link Status” (funkcja warstwy łącza 9), S7 COTP Connection Request, EtherNet/IP ListIdentity. Wszystkie są tylko do odczytu i nie zmieniają stanu sterownika.
5. Brak dopasowania: „Nieznana usługa” i pierwsze 64 bajty odpowiedzi (hex i ASCII), żeby technik mógł ją ocenić. Port zawsze zostaje na liście hosta.

Każda usługa ma oznaczenie „rozpoznana po odpowiedzi” albo „otwarty port, usługa nieustalona”. Nazwa z numeru portu jest tylko podpowiedzią w nawiasie.

**UDP.** Pełnego skanu UDP nie oferujemy, bo brak odpowiedzi nie odróżnia portu otwartego od filtrowanego. Wysyłamy zapytania protokołowe na porty z listy (SNMP 161, DNP3 20000, BACnet 47808, WS-Discovery 3702, SSDP 1900, mDNS 5353, NetBIOS 137) i na porty UDP dopisane we wzorcu. Gdy Windows zgłosi `WSAECONNRESET` (ICMP port unreachable), port jest zamknięty; cisza oznacza „otwarty lub filtrowany”.

### Katalog rozpoznawanych usług

Żaden skaner nie rozpoznaje wszystkich usług; nawet Nmap z tysiącami sygnatur zostawia część jako nieznane. Nexora rozpoznaje ok. 60 usług typowych dla sieci IT, OT i CCTV, a reszta trafia do „nieustalonych” z próbką odpowiedzi. Katalog jest danymi, nie kodem: nowa usługa to nowy wiersz w `assets/services.tsv` (porty-podpowiedzi, transport, identyfikator sondy, wzorzec dopasowania, klasa, poziom bezpieczeństwa). Sygnatury piszemy sami z publicznych specyfikacji protokołów; bazy `nmap-service-probes` nie wolno kopiować (licencja NPSL).

**Poziomy bezpieczeństwa.** *Pasywna*: nic nie wysyłamy, czekamy na baner. *Bezpieczna*: jedno standardowe zapytanie klienta, włączona domyślnie. *OT-opcja*: zapytanie do sterownika tylko do odczytu, domyślnie wyłączone. *Tylko port*: protokół własnościowy lub ryzykowny, nic nie wysyłamy, pokazujemy podpowiedź z numeru portu.

| Obszar | Usługa | Porty-podpowiedzi | Jak rozpoznajemy | Poziom |
| --- | --- | --- | --- | --- |
| IT | SSH, FTP, Telnet, SMTP, POP3, IMAP | 22, 21, 23, 25/587, 110, 143 | Baner serwera, producent z banera SSH | Pasywna |
| IT | VNC, MySQL | 5900–5903, 3306 | Baner `RFB`, pakiet powitalny MySQL | Pasywna |
| IT | HTTP, HTTPS i panele WWW | 80, 443, 8080, 8443, 8000, 8888 | `GET /`, nagłówek `Server`, `<title>`, certyfikat; odciski paneli Hikvision, Dahua, Axis, MikroTik, Siemens, WAGO, Moxa, Teltonika, Fortinet | Bezpieczna |
| IT | RDP | 3389 | X.224 Connection Request | Bezpieczna |
| IT | SMB | 445 | SMB2 NEGOTIATE (wersja, podpisywanie) | Bezpieczna |
| IT | MS-SQL, PostgreSQL | 1433, 5432 | PRELOGIN, SSLRequest | Bezpieczna |
| IT | LDAP, Kerberos | 389/636, 88 | Zapytanie RootDSE bez logowania; dla Kerberos tylko port | Bezpieczna |
| IT | WinRM | 5985/5986 | HTTP `GET /wsman` (kod odpowiedzi) | Bezpieczna |
| IT | DNS | 53 tcp/udp | Zapytanie o rekord SOA strefy root | Bezpieczna |
| IT | NTP | 123 udp | Zapytanie klienta tryb 3 (stratum, źródło) | Bezpieczna |
| IT | SNMP v1/v2c/v3 | 161 udp | GET sysDescr, sysObjectID, sysName; v3 discovery (engine ID bez hasła) | Bezpieczna |
| IT | Drukarki IPP, LPD, JetDirect | 631, 515, 9100 | IPP przez HTTP; LPD i 9100 tylko port | Bezpieczna / Tylko port |
| IT | Redis, MQTT, AMQP | 6379, 1883/8883, 5672 | `PING`; MQTT CONNECT bez hasła i natychmiastowe DISCONNECT; nagłówek AMQP | Bezpieczna |
| IT | SIP | 5060 tcp/udp | `OPTIONS` | Bezpieczna |
| IT | RPC Windows | 135 | Tylko port | Tylko port |
| Sieć | MikroTik Winbox, API | 8291, 8728/8729 | Tylko port (+ producent z MAC i SNMP) | Tylko port |
| Sieć | Cisco Smart Install | 4786 | Tylko port, z ostrzeżeniem w raporcie (znany wektor ataku) | Tylko port |
| CCTV | RTSP | 554, 8554 | `OPTIONS` (nagłówek `Server`, bez strumienia) | Bezpieczna |
| CCTV | ONVIF | 80, 8080, 3702 udp | WS-Discovery Probe; `GetDeviceInformation` bez logowania, gdy kamera pozwala | Bezpieczna |
| CCTV | RTMP | 1935 | Uzgodnienie C0/C1 | Bezpieczna |
| CCTV | Hikvision SDK, Dahua, XMEye | 8000, 37777, 34567 | Tylko port + producent z MAC, HTTP lub ONVIF | Tylko port |
| OT | Modbus TCP | 502, 503, 1502 | Funkcja 43/14 Read Device Identification | OT-opcja |
| OT | Modbus rozszerzony (SunSpec, falowniki, liczniki) | 502 | Odczyt 2 rejestrów od 40000 (znacznik `SunS`), funkcja 3 tylko odczyt | OT-opcja |
| OT | Siemens S7 | 102 | COTP CR, S7 Setup, odczyt SZL (model, firmware) | OT-opcja |
| OT | IEC 61850 MMS | 102 | COTP CR i MMS Initiate, potem Identify (producent, model) | OT-opcja |
| OT | OPC UA | 4840, 4843, 48010 | Wiadomość `HEL`, odpowiedź `ACK` lub `ERR` | OT-opcja |
| OT | IEC 60870-5-104 | 2404 | `TESTFR act` | OT-opcja |
| OT | DNP3 | 20000 tcp/udp | Request Link Status (funkcja łącza 9) | OT-opcja |
| OT | EtherNet/IP i CIP | 44818 tcp/udp, 2222 | ListIdentity (producent, typ, numer seryjny) | OT-opcja |
| OT | BACnet/IP | 47808 udp | Who-Is i ReadProperty obiektu Device (producent, model) | OT-opcja |
| OT | Omron FINS | 9600 udp | Odczyt danych kontrolera (0x0501) | OT-opcja |
| OT | Niagara Fox | 1911, 4911 | Wiadomość `fox hello` | OT-opcja |
| OT | KNX/IP | 3671 udp | SEARCH\_REQUEST | OT-opcja |
| OT | CoAP | 5683 udp | `GET /.well-known/core` | OT-opcja |
| OT | PROFINET | L2 | Tylko pasywnie przy nasłuchu Pktmon lub z PCAP (aktywne DCP wymaga wysyłania ramek L2, niedostępne bez sterownika) | Pasywna |
| OT | CODESYS, GE SRTP, PCWorx, ProConOS, Red Lion Crimson, HART-IP, DLMS/COSEM, Mitsubishi MELSEC | 2455/1217, 18245, 1962, 20547, 789, 5094, 4059, 5006/5007 | Tylko port; producent z MAC i HTTP | Tylko port |

**Wydajność.**

1. Najpierw 2 s pasywnego czekania na baner; część usług rozpoznajemy bez wysłania bajtu.
2. Potem sondy w kolejności podpowiedzianej numerem portu, maks. 4 aktywne próby i 6 s na port, stop na pierwszym trafieniu.
3. Jedna odpowiedź HTTP obsługuje wszystkie odciski paneli WWW naraz (dopasowanie wzorców w pamięci, bez dodatkowych żądań).
4. W przeglądzie według wzorca najpierw tylko sonda oczekiwanej usługi (1 zapytanie); pełna sekwencja dopiero przy niezgodności.
5. Szacunek: host z 5 otwartymi portami ok. 15–20 s; /24 z 40 aktywnymi hostami w profilu OT (4 hosty naraz) ok. 3–4 min.

### Topologia: dane z przełączników przez SNMP

Logika w `topology/switching*` jest poprawna i ma ponad 20 testów syntetycznych bez fałszywych kabli, ale w 1.x nie dostaje danych: LLDP i FDB przychodzą tylko z ręcznego importu CSV. Dlatego w terenie mapa była wyłącznie grupowaniem po podsieciach. Nie była też sprawdzona na prawdziwej sieci (`KNOWN_LIMITATIONS.md`).

W 2.0 skaner sam odczytuje dane L2 z przełączników, które odpowiedziały na SNMP, wyłącznie `GET`/`GETNEXT`/`GETBULK`:

- LLDP-MIB `lldpRemTable` i `lldpLocPortTable` (sąsiedzi i porty),
- BRIDGE-MIB `dot1dBasePortIfIndex`, `dot1dTpFdbTable` oraz Q-BRIDGE `dot1qTpFdbTable`, `dot1qVlanFdbId` (MAC widziane na portach),
- IF-MIB `ifName`, `ifAlias`, `ifOperStatus`, `ifHighSpeed`.

Wyniki trafiają do tych samych nazw kolumn, które już mapuje `sources/feed.rs:72-85`, więc cały istniejący potok topologii zostaje bez zmian. Bez dostępu SNMP do switchy UI mówi wprost: „Mapa L2 niedostępna: brak odczytu SNMP z przełączników” i pokazuje tylko L3 oraz port laptopa z LLDP.

### Wyjście do Internetu

W 1.x Nexora nie sprawdzała realnego wyjścia: oceniała trasy i zadeklarowane polityki, a próba sieciowa była jedna, do ręcznie zatwierdzonego adresu HTTPS. W 2.0 zamiast tego jest osobny przycisk „Test wyjścia z tego portu”, domyślnie wyłączony, z ostrzeżeniem, że na obiekcie OT próba połączenia na zewnątrz może wywołać alarm IDS.

1. Czy karta ma trasę domyślną i przez którą bramę.
2. Zapytanie DNS o stałą nazwę przez serwer DNS obiektu.
3. TCP 443 do 2 stałych adresów (edytowalnych w ustawieniach), gniazdo związane z kartą.
4. Ścieżka ICMP z rosnącym TTL do 8 skoków: która brama, czy pierwszy publiczny adres.

Wynik: „Wyjście: jest / brak / tylko DNS / nieustalone”. Ograniczenie wpisane w raport: wynik dotyczy portu i VLAN laptopa. Czy konkretny PLC lub kamera wychodzi do Internetu, zależy od reguł zapory dla jego adresu i bez odczytu konfiguracji zapory nie da się tego potwierdzić.

## UI: cztery widoki, tabela hostów jako ekran główny

Nawigacja ma 4 pozycje zamiast 9 stron, 7 zakładek audytu i 10 widoków mapy. Tabela hostów jest domyślnym widokiem po skanie, bo technik szuka konkretnego IP, MAC lub producenta, a mapa jest uzupełnieniem.

### Układ okna

- **Górny pasek (stały):** nazwa obiektu i pliku, wybór karty sieciowej z adresem, pole zakresu (np. `10.20.0.0/24`), profil skanu, duży przycisk „Skanuj” zmieniający się w „Zatrzymaj”, wskaźnik stanu zapisu.
- **Lewa nawigacja (zwijana do ikon):** Skan, Hosty, Mapa, Przeglądy. Ustawienia i Pomoc jako ikony na dole.
- **Prawy panel szczegółów:** otwiera się po kliknięciu hosta w tabeli lub na mapie.
- **Pasek stanu (dół):** liczba hostów, czas ostatniego skanu, aktualne tempo pakietów/s podczas skanu.

### Widoki

| Widok | Zawartość |
| --- | --- |
| Skan | Panel „To stanowisko”: karta, IP, brama, DNS, VLAN i port switcha (jeśli LLDP). Formularz skanu: zakres, profil, przełączniki sond OT, nasłuch LLDP (z ikoną tarczy UAC). W trakcie: postęp adresów, liczniki znalezionych hostów według klasy, tabela wyników na żywo. |
| Hosty | Tabela, grupowanie po podsieci, filtry klasy (IT, OT, CCTV, Sieć, Nieznane), wyszukiwanie po IP, MAC, nazwie, producencie, porcie. Eksport CSV z widocznego filtra. |
| Mapa | Domyślnie L3 (podsieci i bramy). L2 dostępna, gdy są dane LLDP/CDP/FDB. Legenda zawsze widoczna. |
| Przeglądy | Lista migawek z datą i liczbą hostów. Porównanie dwóch: nowe, zniknięte, zmienione. Przyciski „Raport PDF” i „Raport zmian PDF”. |

### Kolumny tabeli hostów

| Kolumna | Format | Uwagi |
| --- | --- | --- |
| Zmiana | ikona + tekst: Nowy, Zmieniony, Zniknął | Względem poprzedniego przeglądu; pusta przy pierwszym skanie |
| IP | monospace, sortowanie numeryczne | Wiele adresów: pierwszy + licznik „+2” |
| MAC | monospace, format `AA:BB:CC:DD:EE:FF` | Oznaczenie „losowy” dla bitu lokalnie administrowanego |
| Producent | z OUI, skrócony do 24 znaków | Pełna nazwa w podpowiedzi |
| Klasa | ikona + słowo | Kolor nigdy bez słowa |
| Nazwa | DNS, NetBIOS, mDNS, sysName lub ręczna | Źródło nazwy w podpowiedzi |
| Usługi | np. `502 Modbus · 80 HTTP · +3` | Pełna lista w panelu |
| Model / firmware | z SNMP, ONVIF, Modbus 43/14, HTTP | Puste, gdy urządzenie się nie przedstawiło |
| Ostatnio widziany | `HH:MM` dziś, data dla starszych |  |

### Panel hosta

Sekcje w kolejności: Identyfikacja (IP, MAC, producent, klasa, nazwa, model, firmware), Usługi (port, protokół, stan, baner), Położenie w sieci (podsieć, brama, port switcha z LLDP/FDB), Skąd to wiemy (źródło i czas każdej wartości), Historia (zmiany między przeglądami), Notatka i 3 pola ręczne (nazwa własna, rola, lokalizacja).

### Czytelność

- Dodać osadzony font monospace na licencji OFL (np. JetBrains Mono lub Cascadia Code) i używać go dla IP, MAC, portów, OID, numerów seryjnych. Dziś `Monospace` wskazuje na Lato (`desktop/skin.rs:102`).
- Tabela: wiersz 28 px, tekst 13,5 px, naprzemienne tło wierszy, stały nagłówek, kolumny o stałej szerokości dla IP i MAC.
- Tryb wysokiego kontrastu do pracy w terenie (słońce, szafa) obok jasnego i ciemnego.
- Klasy urządzeń: 5 kolorów, każdy z ikoną i słowem; stany zmian: 3 kolory z ikoną.
- Język technika zamiast modelu danych: „Pewność: potwierdzone / prawdopodobne / nieustalone” zamiast „siła dowodu”, „Przegląd” zamiast „migawka/rewizja”, usunąć „domena”, „przedział”, „odcięcie” z UI.
- Skróty: F5 skanuj, Esc zatrzymaj, Ctrl+F szukaj, Ctrl+E eksport CSV, Ctrl+1…4 widoki.
- Minimalna rozdzielczość 1366×768: tabela pokazuje 6 kolumn podstawowych, reszta w panelu.

## Wzorzec obiektu: szablon przeglądu znanej sieci

Wzorzec jest warto dodania, bo to właśnie on zamienia skan w przegląd okresowy. W minimalnej formie to jedna tabela i jeden wariant porównania (szacunek: 1,5–2 tys. linii), więc nie komplikuje narzędzia. Nie budujemy biblioteki szablonów producentów ani silnika reguł.

**Jak działa.**

1. Po pierwszym skanie technik klika „Zapisz jako wzorzec” i odznacza hosty, które nie powinny tam być.
2. Wzorzec zapamiętuje: plan skanu (zakresy, profil, włączone sondy, dodatkowe porty, port SNMP i wersję bez hasła), listę oczekiwanych hostów (MAC, IP, nazwa, klasa), oczekiwane otwarte porty każdego hosta i oczekiwany firmware.
3. Kolejny przegląd: „Przegląd według wzorca” uruchamia ten sam plan jednym kliknięciem.
4. Wynik to lista odchyleń: nieznany host, brakujący host, nowy otwarty port, zamknięty port oczekiwany, zmiana firmware, zmiana IP–MAC.
5. Technik może zaakceptować odchylenie jako nową normę (aktualizacja wzorca z datą i notatką) albo zostawić je w raporcie.

**Model.** Tabele `baseline` (`id`, `created`, `plan_json`, `note`) i `baseline_host` (`baseline_id`, `host_id`, `expected_ports`, `expected_firmware`, `note`). Wzorzec jest jeden aktywny na projekt; poprzednie wersje zostają tylko do odczytu.

**Granica złożoności.** Bez wag, ocen procentowych, kategorii zgodności i statusu PASS/FAIL. Raport mówi tylko „zgodne z wzorcem” albo wylicza różnice.

## Specyfikacja dla Codexa: 12 kroków, każdy jako osobny PR

Strategia: nowy rdzeń i nowe UI powstają obok starego kodu, potem `main.rs` przełącza się na nowe UI, a dopiero na końcu usuwamy stare moduły. Dzięki temu każdy PR się kompiluje i przechodzi `cargo test`. Każdy krok kończy się zielonym `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` na `x86_64-pc-windows-msvc`.

1. **Archiwizacja i porządek repozytorium.**
   1. Utwórz tag `v1.0.0-rc.1-archive` na `6e705bc`. Przenieś `downloads/p63/*` do załączników GitHub Release tego tagu, usuń katalog `downloads/` z gałęzi.
   2. Usuń `validation/`, `scripts/Test-*.ps1`, `scripts/Invoke-Scenario.ps1`, `scripts/Inspect-Screens.ps1`, `TEST_REPORT.md`, `RELEASE_CHECKLIST.md`, `BENCHMARKS.md`, `docs/KSC_PL.md`, `docs/PAKIETY_PL.md`, `docs/INTERNET_PL.md`, `docs/VPN_PL.md`, `docs/POMIAR_PL.md`, `docs/ODZYSKIWANIE_PL.md`, `examples/sign-pack.rs`. Zostaw skrypty budowania wraz z ich zależnościami: `scripts/Build.ps1`, `scripts/Collect-Licenses.ps1`, `scripts/Resolve-Packages.ps1` (dołączany przez Build i Test-Binary), `scripts/Test-Binary.ps1` (kontrole PE, importów DLL i licencji wywoływane z `Build.ps1:102`), `scripts/Invoke-Nexora.ps1` (używany przez Test-Binary) oraz `docs/BUILD.md`. `Test-Binary.ps1` to wyjątek od reguły usuwania `scripts/Test-*.ps1`. `scripts/Package.ps1` przepisz w tym samym kroku: dziś wywołuje `validation/bundle.py` i wymaga Pythona, katalogu DEMO oraz wyników odbioru 1.x z `validation/results` (m.in. przebiegu wielogodzinnego), więc po usunięciu `validation/` przestałby działać. Nowa wersja ma być czystym PowerShellem bez Pythona i przyjmować tylko `-Build` i `-Output`. Pakuje `Nexora.exe`, licencje i SBOM z katalogu builda, `README.md` i `docs/INSTRUKCJA_PL.md` do `Nexora-Portable.zip`, zapisuje `SHA256SUMS.txt` i sprawdza oba skróty po zapisie. Bez raportów DEMO i bez wyników walidatorów 1.x. Kryterium kroku: `Build.ps1` i nowy `Package.ps1` działają na bieżącym kodzie, a `rg "validation/" scripts` nic nie zwraca
   3. Dodaj `docs/SPEC_V2_PL.md` z treścią tego dokumentu; stary `SPEC_PL.md` oznacz nagłówkiem „Archiwum 1.0”.
   4. Dodaj workflow CI (GitHub Actions, `windows-latest`): fmt, clippy, test, build release.
2. **Nowy model danych i magazyn (`src/model.rs`, `src/store.rs`).**
   1. Typy: `Scan`, `Host`, `Observation`, `Service`, `Link`, `Import` według sekcji o architekturze. Enumy `Source`, `Confidence`, `HostClass`, `ScanStatus`, `PortState` z `serde`. `PortState` ma 4 warianty: `Open`, `Closed`, `Filtered`, `OpenOrFiltered`; UI i raport pokazują ostatni jako „otwarty lub filtrowany”, a porównanie przeglądów nie zgłasza zmiany `OpenOrFiltered` ↔ `Open`, gdy różnica wynika tylko z tego, że jeden ze skanów dostał odpowiedź protokołową
   2. SQLite schemat 3, tabele jak w sekcji o architekturze, `PRAGMA user_version = 3`, WAL, jedna transakcja na zapis wyniku skanu w porcjach po 500 wierszy.
   3. Otwieranie pliku ze schematem 2 (Nexora 1.x): komunikat „To projekt Nexora 1.x. Otwórz go w wersji archiwalnej albo zaimportuj hosty” i akcja importu tylko źródeł `Nmap XML` i aktywów `lifecycle=observed`. Plik zaszyfrowany 1.x: tylko komunikat, bez importu.
   4. Testy: zapis i odczyt, przerwanie w połowie transakcji, plik tylko do odczytu, plik z przyszłym `user_version`.
3. **Plan skanu i limiter (`src/scan/plan.rs`, `src/scan/rate.rs`).**
   1. `ScanPlan` buduje się z wybranej karty (GUID + bieżący LUID), listy zakresów CIDR lub `a-b`, profilu, przełączników sond. Walidacja: zakres nie może zawierać adresów multicast i broadcast jako celów hostów; suma adresów ponad 1024 wymaga flagi `confirmed_large`; ponad 65 536 jest odrzucana.
   2. Domyślny zakres = prefiks IPv4 karty. IPv6: tylko adresy z cache sąsiadów i odpowiedzi multicast (bez przeglądania /64).
   3. Globalny token bucket w pakietach/s według profilu, wspólny dla wszystkich wątków, plus semafor połączeń na host.
   4. Anulowanie przez `Arc<AtomicBool>` sprawdzany przed każdym pakietem.
4. **Silnik skanu (`src/scan/runner.rs`, `arp.rs`, `icmp.rs`, `tcp.rs`).**
   1. Kolejność: kontekst karty, ARP dla adresów on-link, ICMP dla adresów off-link oraz on-link bez odpowiedzi ARP, TCP connect tylko do hostów żywych (wyłącznie przy `--assume-up` do wszystkich).
   2. ARP przez `ResolveIpNetEntry2` z `InterfaceLuid` karty; timeout 1 s, 1 ponowienie. ICMP przez `IcmpSendEcho2Ex` z adresem źródłowym karty, timeout 1 s. TCP przez `socket2`: `bind` na adres karty, non-blocking connect, timeout 1,5 s; `RST` = closed, timeout = filtered.
   3. Wywołania Win32 opakowane w `src/system/` (tam jedyne `unsafe`), z testami na atrapie interfejsu przez trait `NetApi`.
   4. Każdy wynik jako zdarzenie `ScanEvent` w kanale `crossbeam` o pojemności 1024; UI czyta zdarzenia co klatkę, store zapisuje porcjami.
5. **Sondy identyfikujące (`src/scan/probes/*.rs`).**
   1. Jeden plik na protokół, wspólny trait `Probe { fn applies(&HostState) -> bool; fn run(&Target, &Budget) -> Vec<Observation>; }`.
   2. Parsery odpowiedzi bez alokacji ponad 64 KB, z twardym timeoutem i bez interpretacji treści poza wydobyciem pól.
   3. Zapytania OT (Modbus 43/14, S7 SZL, ENIP ListIdentity, BACnet Who-Is) za osobnymi flagami w `ScanPlan`, domyślnie `false`.
   4. Testy jednostkowe na nagranych odpowiedziach (pliki binarne w `tests/fixtures/probes/`), w tym ucięte i złośliwe.
6. **OUI i klasyfikacja (`src/scan/oui.rs`, `src/classify.rs`).**
   1. Osadź skompresowaną listę IEEE MA-L/MA-M/MA-S generowaną skryptem do `assets/oui.bin`; najpierw sprawdź i zapisz w `docs/LICENCJE_PL.md` warunki redystrybucji rejestru IEEE.
   2. Klasyfikacja deterministyczna z tabeli reguł (port, odpowiedź protokołu, producent → klasa) z polem `reason`. Odpowiedź protokołu OT lub ONVIF przeważa nad samym producentem. Brak dowodu = `Unknown`.
7. **Korelacja hostów (`src/correlate.rs`).**
   1. W obrębie jednego segmentu L2: ten sam MAC (nielosowy) = ten sam host. Za routerem: nie używać MAC (to MAC bramy), tylko IP + nazwa lub sysName lub numer seryjny.
   2. Między przeglądami: dopasowanie po MAC, potem po IP + jednej cesze zgodnej; inaczej nowy host z oznaczeniem „możliwe dopasowanie”.
   3. Zachowaj zasadę z 1.x: sam IP, nazwa lub OUI nie scalają hostów.
8. **Topologia uproszczona (`src/topology/`).**
   1. Zostaw `switching.rs`, `switching/identity.rs`, `switching/learning.rs` i testy z `tests/topology.rs` (zero fałszywych kabli).
   2. Usuń projekcje inne niż L2 i L3 oraz układy poza warstwowym i ręcznym. `View` ma 2 warianty.
   3. L3: węzeł podsieci, węzeł bramy, hosty pogrupowane w podsieci; bez rysowania kabli.
9. **Źródła pasywne i importy.** Usuń `sources/xml.rs` i testy importu Nmap XML. W `sources/tables.rs` ogranicz sekcje do `arp`, `lldp`, `cdp`, `fdb`, `dhcp`, `if_mib`, `bridge`. W `sources/capture.rs` zostaw tylko ekstrakcję MAC, IP, LLDP, CDP, VLAN i rozpoznanych protokołów. Pomocnik Pktmon: tryb nasłuchu 60 s, filtr na ramki LLDP (0x88CC), CDP, ARP, DHCP, wynik do `capture.rs`.
10. **Przeglądy i raporty (`src/diff.rs`, `src/reports/`).**
    1. `diff(prev, curr)` zwraca listy: nowe, zniknięte, zmienione (IP, MAC, nazwa, porty, model, firmware, klasa). „Zniknął” tylko gdy zakres obecnego skanu obejmował adres i skan był kompletny; inaczej „nie sprawdzono”.
    2. Raport „Przegląd sieci” PDF: strona tytułowa (obiekt, data, wykonawca, karta, zakres, profil), podsumowanie liczb według klasy i podsieci, tabela hostów, tabela usług, mapa L3, ograniczenia skanu.
    3. Raport „Zmiany” PDF oraz eksport CSV i JSON tego samego modelu. Wykorzystaj istniejący `reports/pdf.rs` i `reports/typeface.rs`; usuń pozostałe szablony.
11. **Nowe UI (`src/ui/`) i przełączenie `main.rs`.** Zbuduj widoki z sekcji o UI w nowym module, przenosząc tylko potrzebne kawałki `skin.rs`, `icons.rs`, `jobs.rs`, `map/canvas.rs`. Dodaj font monospace OFL. Po przełączeniu `main.rs` stary `src/desktop/` przestaje być kompilowany.
12. **Usunięcie martwego kodu i zależności.** Usuń `src/desktop/`, `src/audit/` (poza przeniesionym `changes.rs`), `src/vpn.rs`, `src/storage/` (poza przeniesioną logiką), `src/system/online*`, `src/system/printing.rs`, `src/system/locked.rs`, `src/system/nmap.rs`, `src/catalog.rs`, `src/notices.rs` jeśli licencje przenosimy do okna „O programie”, `src/batch*` (najpierw przenieś obsługę --verify-runtime i --verify-licenses do main.rs, bo bez nich Test-Binary.ps1 i cały Build.ps1 przestaną działać), starą część `src/demo.rs`, `assets/controls.tsv`, `assets/checklists.tsv`, `assets/fields.tsv`. Uruchom `cargo machete` i usuń nieużywane zależności. Odtwórz SBOM. Zaktualizuj `README.md`, `docs/INSTRUKCJA_PL.md` (cel: 2 strony), `docs/ARCHITECTURE.md`.

Opcjonalnie po kroku 12: tryb wiersza poleceń `Nexora.exe --scan --iface <GUID> --range <CIDR> --profile ot --out <plik.nexora>` do powtarzalnych przeglądów z harmonogramu Windows.

**Uzupełnienia kroków po decyzjach z 16.12.**

- **Krok 5a, rozpoznanie usług niezależne od portu.** `src/scan/service.rs`: dla każdego otwartego portu TCP sekwencja baner, TLS, HTTP, sondy OT, jak w sekcji o usługach. Lista podstawowa portów i katalog usług w `assets/services.tsv` według sekcji „Katalog rozpoznawanych usług”, ładowany przy starcie i sprawdzany testem (unikalne identyfikatory, poprawne wzorce, każda sonda ma test na nagranej odpowiedzi). Tryb „Pełny TCP” tylko dla zaznaczonych hostów, z oszacowaniem czasu przed startem.
- **Krok 8a, SNMP dla topologii.** `src/scan/snmp_walk.rs`: GETBULK (max-repetitions 10) tabel LLDP-MIB, BRIDGE-MIB, Q-BRIDGE-MIB i IF-MIB z hostów, które odpowiedziały na SNMP i mają `sysServices` z bitem warstwy 2. Wiersze mapuj na nazwy kolumn z `sources/feed.rs` i podawaj do istniejącego potoku `topology`.
- **Krok 9a, test wyjścia do Internetu.** `src/scan/egress.rs` z czterema próbami z sekcji o Internecie, osobny przycisk, wynik zapisany w `scan` jako obserwacja stanowiska.
- **Krok 10a, wzorzec obiektu.** Tabele `baseline` i `baseline_host`, akcje „Zapisz jako wzorzec”, „Przegląd według wzorca”, „Akceptuj odchylenie”; `diff` dostaje wariant porównania ze wzorcem; raport „Zmiany” ma sekcję odchyleń od wzorca.

## Przypadki brzegowe i kryteria odbioru

Każdy przypadek poniżej ma mieć test automatyczny (na atrapie `NetApi` lub na nagranych odpowiedziach) albo opisany test ręczny w izolowanej sieci laboratoryjnej. Żadnego testu aktywnego na sieci produkcyjnej.

### Sieć i zakres

| Przypadek | Oczekiwane zachowanie |
| --- | --- |
| Karta ma kilka adresów IPv4 lub kilka prefiksów | Lista prefiksów do wyboru, domyślnie pierwszy niebełdący APIPA |
| Karta z adresem APIPA 169.254.x.x lub bez bramy | Ostrzeżenie „Brak DHCP lub kabel w izolowanej sieci”, skan /16 zablokowany, sugestia ręcznego zakresu |
| Zakres /16 lub większy | Wymaga potwierdzenia z szacowanym czasem przy limicie profilu; ponad 65 536 adresów odrzucony |
| Zakres zawiera adres sieci, broadcast lub własny adres laptopa | Pomijane, w podsumowaniu liczba pominiętych |
| Aktywny VPN z tym samym prefiksem co sieć obiektu | Pakiety wiązane do adresu wybranej karty; ostrzeżenie o kolizji tras przed startem |
| Wi-Fi i Ethernet jednocześnie | Skan wyłącznie przez wybraną kartę, żadnego automatycznego wyboru innej |
| Kabel odłączony w trakcie skanu | Skan przechodzi w stan „przerwany”, wyniki częściowe zapisane, bez przełączenia karty |
| Zapora Windows blokuje ICMP lub porty wyjściowe | Hosty z ARP nadal wykryte; komunikat o możliwej blokadzie, gdy 0 odpowiedzi ICMP przy >0 ARP |
| Proxy ARP na routerze (wszystkie IP z tym samym MAC) | Wykryć >5 IP z jednym MAC, oznaczyć „proxy ARP prawdopodobne”, nie scalać hostów |
| Duplikat IP (dwa MAC dla jednego IP w jednym skanie) | Oba hosty zachowane, flaga „konflikt IP” w tabeli i raporcie |
| Losowy MAC (bit lokalnie administrowany) | Nie używać do korelacji między przeglądami, etykieta „losowy” |
| HA lub VRRP (adres wirtualny) | MAC `00:00:5E:00:01:xx` oznaczony jako wirtualny, nie jako osobne urządzenie fizyczne |
| Host odpowiada tylko na ARP, nie na ICMP i TCP | Klasa `Unknown`, stan „żywy (tylko L2)” |
| Sieć zdalna za routerem | Brak MAC, korelacja po IP i nazwie, dopisek „za bramą X” |

### Bezpieczeństwo OT i zachowanie skanera

| Przypadek | Oczekiwane zachowanie |
| --- | --- |
| Profil OT bezpieczny | Pomiar w teście: nie więcej niż 20 pakietów/s w oknie 1 s i nie więcej niż 1 połączenie TCP na host naraz |
| Sondy OT wyłączone (domyślnie) | Żaden pakiet na 102, 502, 44818, 20000 poza TCP SYN/connect; test sprawdza treść wysłanych bajtów przez atrapę |
| Modbus odpowiada wyjątkiem 0x01 (nieobsługiwana funkcja) | Zapisać „Modbus bez identyfikacji”, bez ponowień |
| Urządzenie zamyka połączenie lub odpowiada śmieciami | Timeout lub błąd parsera nie przerywa skanu, host oznaczony „odpowiedź nieczytelna” |
| Odpowiedź ponad 64 KB lub niekończący się strumień HTTP | Cięcie po limicie, brak wzrostu pamięci |
| SNMP z community innym niż domyślne | Brak odpowiedzi = „SNMP niedostępne lub inne community”, nie „brak SNMP” |
| Kliknięcie „Zatrzymaj” | Ostatni pakiet wysłany w ciągu 1 s, wynik częściowy zapisany ze stanem „zatrzymany” |
| Odmowa UAC dla nasłuchu LLDP | Skan aktywny trwa dalej, w panelu stanowiska „LLDP: brak uprawnień” |
| Pktmon zajęty przez inną sesję | Nie zatrzymywać cudzej sesji, komunikat i kontynuacja bez nasłuchu |

### Przeglądy i dane

| Przypadek | Oczekiwane zachowanie |
| --- | --- |
| Pierwszy przegląd na obiekcie | Kolumna „Zmiana” pusta, raport zmian niedostępny z wyjaśnieniem |
| Drugi skan z mniejszym zakresem lub przerwany | Hosty spoza zakresu = „nie sprawdzono”, nie „zniknął” |
| Host zmienił IP z DHCP | Dopasowanie po MAC, zmiana „IP: A → B”, jeden host |
| Wymiana urządzenia na to samo IP (nowy MAC) | Stary „zniknął”, nowy „nowy”, sugestia „możliwa wymiana” |
| Plik projektu na pendrivie, wyjętym podczas zapisu | Transakcja SQLite niepełna nie psuje pliku; komunikat i ponowny zapis w innej lokalizacji |
| Plik z Nexora 1.x lub zaszyfrowany 1.x | Jak w kroku 2.3 specyfikacji |
| 5000 hostów w jednym projekcie | Tabela przewija się płynnie (wirtualizacja wierszy), mapa L3 grupuje podsieci |

### Usługi, topologia i Internet

| Przypadek | Oczekiwane zachowanie |
| --- | --- |
| OPC UA na porcie innym niż 4840 | Rozpoznane po odpowiedzi `ACK`/`ERR` na `HEL`, oznaczenie „OPC UA (port niestandardowy)” |
| HTTP na porcie 502 | Rozpoznane jako HTTP, nie jako Modbus; podpowiedź numeru portu odrzucona |
| Usługa milczy i nie reaguje na żadną próbę | „Otwarty port, usługa nieustalona”, port widoczny na liście hosta i w raporcie |
| Odpowiedź binarna nieznanego protokołu | Zapisane pierwsze 64 bajty w hex i ASCII, bez interpretacji |
| Host z kilkuset otwartymi portami (np. tarpit lub firewall odpowiadający na wszystko) | Po 200 otwartych portach przerwać rozpoznawanie dla hosta, oznaczyć „prawdopodobnie zapora lub tarpit” |
| Switch odpowiada na SNMP, ale bez LLDP-MIB | Topologia tylko z FDB, kable nie są potwierdzone, mapa pokazuje „widoczny przez port X” |
| Switch z FDB per VLAN dostępnym tylko przez community `public@VLAN` (Cisco) | Komunikat „FDB per VLAN wymaga osobnego odczytu”; możliwość wpisania listy VLAN w planie skanu |
| Niezarządzalny switch między dwoma zarządzalnymi | Segment nieustalony, bez wymyślonego urządzenia (test z 1.x) |
| Brak odpowiedzi SNMP od żadnego przełącznika | Mapa L2 wyłączona z wyjaśnieniem, nie pusta |
| Test wyjścia: DNS działa, TCP 443 nie | Wynik „tylko DNS”, nie „brak Internetu” |
| Test wyjścia na karcie bez trasy domyślnej | Bez wysyłania pakietów, wynik „brak trasy z tej karty” |
| Przegląd według wzorca, host oczekiwany poza zakresem obecnego skanu | „Nie sprawdzono”, nie „brakujący” |

### Kryteria odbioru 2.0

- [ ] Na sieci laboratoryjnej (router, 2 switche z LLDP, PLC lub symulator Modbus, kamera ONVIF, 5 stacji) skan profilu OT wykrywa wszystkie urządzenia, klasyfikuje kamerę jako CCTV i PLC jako OT, a port switcha laptopa pokazuje z LLDP.
- [ ] Czas skanu /24 w profilu OT poniżej 5 minut, w profilu IT poniżej 1 minuty.
- [ ] Od uruchomienia EXE do pierwszego wyniku: maks. 3 kliknięcia (karta, Skanuj).
- [ ] Raport „Przegląd sieci” i „Zmiany” generują się z obu migawek DEMO bez błędów; CSV otwiera się w Excelu PL z polskimi znakami.
- [ ] Brak zależności od Nmapa, Npcapa i uprawnień administratora (poza opcjonalnym nasłuchem LLDP).
- [ ] Kod Rust poniżej 27 tys. linii, `cargo test` zielony, testy topologii z 1.x nadal bez fałszywych kabli.
- [ ] W UI nie występują słowa: KSC, migawka, rewizja, domena, siła dowodu, inwestor.
