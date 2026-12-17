# Źródła i wersje

> Dokument dotyczy archiwalnej wersji 1.x. Bieżące działanie opisuje [instrukcja 2.0](INSTRUKCJA_PL.md).

**Data przeglądu wszystkich pozycji w tabeli to 16 grudnia 2026 r.** Dla stron bez numeru wydania wskazano nazwę kontraktu, instytucję lub rodzaj dokumentu. Rejestr odnosi się do wersji 1.0.0-rc.1. Dla źródeł prawnych dzień odczytu i data obowiązywania aktu to osobne informacje.

Dla bibliotek podano konkretne wydanie z `Cargo.lock`, a dla eksperymentu PDF z `validation/printpdf/Cargo.lock`. Adresy docs.rs wskazują właściwą dokumentację. Gdy kopia WWW była niedostępna, sprawdzano zawartość pobranego archiwum Cargo, w tym dokumentację modułu `src/lib.rs`. Dotyczy to eframe, calamine, rust_xlsxwriter, printpdf, pcap-parser i etherparse. Wersje użyte do redystrybucji mają odrębne kontrole źródeł. Dokumentacja API pomaga ustalić znaczenie danych. Wydajność, dostępność funkcji i granice widoczności wymagają pomiaru.

| Źródło i bezpośredni adres | Wersja lub zakres | Zastosowanie | Ograniczenia |
|---|---|---|---|
| [Nmap dla Windows](https://nmap.org/book/inst-windows.html) | wydanie internetowe | oficjalny odsyłacz dla operatora | bez instalacji i uruchamiania programu |
| [Nmap XML](https://nmap.org/book/output-formats-xml-output.html) | XML Output | pola hostów, portów i źródła | raport może być ucięty, stan zachowany według źródła |
| [NPSL](https://nmap.org/npsl/) | tekst udostępniony przez autora | przegląd warunków użycia wyników | liczy się wersja licencji dla konkretnego wydania |
| [Nmap OEM](https://nmap.org/oem/) | oferta producenta | ocena odrębnych praw dystrybucyjnych | brak komponentów OEM w aplikacji |
| [Npcap OEM](https://npcap.com/oem/) | oferta producenta | rozdzielenie instalacji operatora i redystrybucji | sterownik poza paczką |
| [GetAdaptersAddresses](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getadaptersaddresses) | Win32, AF_UNSPEC | adresy, prefiksy, DNS, bramy | obraz może zmienić się między wywołaniami |
| [GetIpNetTable2](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getipnettable2) | Win32, MIB_IPNET_ROW2 | sąsiedzi IPv4 i IPv6 oraz stan | cache, także wpisy nieaktualne |
| [GetIpForwardTable2](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getipforwardtable2) | Win32, MIB_IPFORWARD_ROW2 | prefiksy, następny skok i metryki | brak potwierdzenia dostępności |
| [GetIfTable2](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getiftable2) | Win32, MIB_IF_ROW2 | tożsamość i właściwości karty | ifIndex może zostać użyty ponownie |
| [IEEE 802.1AB](https://www.ieee802.org/1/pages/802.1ab.html) | opis projektu IEEE | zakres LLDP i identyfikacja sąsiada | opis publiczny, bez treści płatnej normy |
| [BRIDGE-MIB](https://www.rfc-editor.org/rfc/rfc4188.html) | RFC 4188 | dot1dBasePortIfIndex i dot1dTpFdbPort | port mostu może różnić się od ifIndex |
| [Q-BRIDGE-MIB](https://www.rfc-editor.org/rfc/rfc4363.html) | RFC 4363 | dot1qVlanFdbId i dot1qTpFdbPort | VLAN mogą współdzielić bazę FDB |
| [IF-MIB](https://www.rfc-editor.org/rfc/rfc2863.html) | RFC 2863 | warstwy interfejsów, indeksy i liczniki | potrzebny kontekst eksportu i wersja urządzenia |
| [egui](https://github.com/emilk/egui) | 0.38.1 | model okna i własny zestaw komponentów | rzeczywisty koszt zależy od renderera |
| [eframe](https://docs.rs/eframe/0.38.1/eframe/) | 0.38.1 | okno natywne, AccessKit, wgpu lub glow | kod paczki Cargo, testy na bieżącym sterowniku |
| [petgraph](https://docs.rs/petgraph/0.8.3/petgraph/) | 0.8.3 | StableGraph w projekcji | indeksy grafu nie są trwałymi identyfikatorami |
| [rusqlite](https://github.com/rusqlite/rusqlite) | 0.44.0 | transakcje, kopie i ograniczenia bazy | współbieżność kontroluje aplikacja |
| [SQLite Backup API](https://sqlite.org/backup.html) | SQLite 3.55.0 | spójna kopia stanu | wymaga zakończenia i sprawdzenia operacji |
| [quick-xml](https://docs.rs/quick-xml/0.42.0/quick_xml/) | 0.42.0 | strumieniowy odczyt dokumentów | ograniczenia XML i niedozwolone encje w warstwie aplikacji |
| [calamine](https://docs.rs/calamine/0.40.0/calamine/) | 0.40.0 | arkusze XLSX | kod paczki Cargo, ograniczenia typu i rozmiaru w importerze |
| [rust_xlsxwriter](https://docs.rs/rust_xlsxwriter/0.106.0/rust_xlsxwriter/) | 0.106.0 | tabele i arkusze zwrotne | kod paczki Cargo, zgodność badana także przez openpyxl |
| [printpdf](https://docs.rs/printpdf/0.13.2/printpdf/) | 0.13.2 | oddzielna próba wielostronicowa | kod paczki Cargo, poza aplikacją i jej SBOM |
| [UKSC](https://eli.gov.pl/eli/DU/2026/20/ogl) | Dz.U. 2026 poz. 20 | tekst jednolity | konieczny odczyt późniejszych zmian |
| [Nowelizacja UKSC](https://eli.gov.pl/eli/DU/2026/252/ogl) | Dz.U. 2026 poz. 252 | przesłanki i przejścia | wymaga ustalenia dat i kwalifikacji podmiotu |
| [NSC](https://www.gov.pl/web/baza-wiedzy/narodowe-standardy-cyber) | zbiór internetowy | źródła praktyk i zaleceń | zakres obowiązywania ustala recenzent |
| [Zabezpieczanie OT](https://www.gov.pl/web/baza-wiedzy/zabezpieczania-technologii-operacyjnych-ang-operational-technology---ot) | materiał administracji | przegląd ograniczeń operacyjnych | zalecenia wymagają oceny wdrożenia |
| [NIS 2](https://eur-lex.europa.eu/eli/dir/2022/2555/oj) | dyrektywa (UE) 2022/2555 | kontekst regulacyjny | dla obowiązków w Polsce wymagany przegląd prawa krajowego |
| [CERT Polska](https://cert.pl/) | serwis zespołu | komunikaty i materiały | bez automatycznej aktualizacji i odpytywania z programu |
| [Packet Monitor](https://learn.microsoft.com/en-us/windows-server/networking/technologies/pktmon/pktmon) | Windows, opis narzędzia | ograniczenia obserwacji i dostępne wersje | sama obecność nie zapewnia dostępu |
| [pktmon](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/pktmon) | dokumentacja polecenia | ocena możliwości oraz konwersji | różnice stanów między wydaniami Windows |
| [GetIfEntry2](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getifentry2) | Win32, MIB_IF_ROW2 | różnice liczników w czasie | reset i zmiana łącza wymagają rozdzielenia próbek |
| [pcap-parser](https://docs.rs/pcap-parser/0.17.0/pcap_parser/) | 0.17.0 | czytanie PCAP i PCAPNG | kod paczki Cargo, konieczne przypisanie interfejsu do sekcji |
| [etherparse](https://docs.rs/etherparse/0.21.1/etherparse/) | 0.21.1 | odczyt wybranych nagłówków | kod paczki Cargo, brak rekonstrukcji treści użytkowej |
| [Nowelizacja](https://eli.gov.pl/api/acts/DU/2026/815/text/T/D20260815L.pdf#page=53) | Dz.U. 2026 poz. 815 | zmiany w art. 20 aktu zmieniającego | korzystano z właściwego pliku ELI |
| [UKSC, tekst ujednolicony](https://eli.gov.pl/api/acts/DU/2026/20/text/U/D20260020Lj.pdf) | 09.11.2026 | m.in. art. 7 ust. 2 pkt 9–10, art. 8 i 10 | wykładnia oraz aktualność wymagają potwierdzenia na dzień audytu |
| [Urządzenia brzegowe](https://www.gov.pl/web/cyfryzacja/rekomendacja-pelnomocnika-rzadu-do-spraw-cyberbezpieczenstwa-dotyczaca-utrzymywania-i-konfiguracji-urzadzen-na-styku-sieci-i-internetu) | rekomendacja administracji | przegląd zabezpieczeń routera | ocena zależy od wersji i kompletności konfiguracji |
| [Windows Design](https://learn.microsoft.com/windows/apps/design/) | wskazówki Windows Apps | nawigacja, fokus, układ i skalowanie | natywna aplikacja używa własnych komponentów |
| [W3C WCAG](https://www.w3.org/TR/WCAG22/) | 2.2 | kontrast, obsługa klawiaturą i dostępność | odniesienie dla desktopu, brak deklaracji pełnej zgodności |
| [SHGetKnownFolderPath](https://learn.microsoft.com/en-us/windows/win32/api/shlobj_core/nf-shlobj_core-shgetknownfolderpath) | Win32, Known Folders | docelowy folder użytkownika | przekierowanie i odmowa dostępu możliwe |
| [KNOWNFOLDERID](https://learn.microsoft.com/en-us/windows/win32/shell/knownfolderid) | Win32, FOLDERID_Downloads | identyfikator Pobranych | ścieżka i język powłoki mogą się różnić |
| [Nowelizacja](https://eli.gov.pl/api/acts/DU/2026/1003/text/I/D20261003.pdf#page=33) | Dz.U. 2026 poz. 1003 | stan prawa i relacje aktów | sprawdzić datę i wersję regulacji |
| [NPSL §3](https://svn.nmap.org/nmap/LICENSE) | plik licencyjny wydawcy | granice przetwarzania dostarczonych wyników | brak prawa do automatycznego włączenia innych produktów |
| [Npcap](https://github.com/nmap/npcap/blob/master/LICENSE) | tekst licencji wydawcy | warunki działania i dystrybucji sterownika | brak Npcap w paczce |
| [SQLite locking](https://www.sqlite.org/lockingv3.html#rollback) | 3.55.0 | odtworzenie pary baza i journal | spójność pary i brak aktywnego zapisu |
| [SQLite](https://www.sqlite.org/howtocorrupt.html) | 3.55.0 | blokady i integralność | ograniczenia sieciowych systemów plików |
| [GetExtendedTcpTable](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedtcptable) | Win32 | lokalne gniazda TCP | krótkie sesje mogą się zmienić przy drugim odczycie |
| [GetExtendedUdpTable](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedudptable) | Win32 | lokalne punkty UDP | bez wymyślania zdalnego końca |
| [MikroTik](https://help.mikrotik.com/docs/spaces/ROS/pages/328155/Configuration%2BManagement) | RouterOS, tekst RSC | porządek i zakres eksportu | domyślne wartości mogą nie być wyeksportowane |
| [Teltonika](https://wiki.teltonika-networks.com/view/TSW202_Maintenance) | TSW202 | kontekst utrzymania i wersji | próba parsera wycinków UCI, bez oceny całego firmware |
| [WAGO](https://www.wago.com/us/pfc200) | PFC200 | rodzina kontrolera | brak publicznego uniwersalnego schematu eksportu |
| [Moxa](https://moxa.com/getmedia/3347b65c-f721-41cf-a1e9-6037affa30a9/moxa-nport-5000-series-manual-v7.5.pdf#page=18) | NPort 5000, instrukcja 7.5 | kontekst parametrów i urządzeń | testowano wyłącznie określone próbki użytkowe |
| [Fortinet](https://docs.fortinet.com/document/fortigate/7.4.0/cli-reference/8620/config-system-interface) | FortiOS 7.4.0 | bloki konfiguracji interfejsów | częściowa obserwacja tekstu |
| [Cisco](https://www.cisco.com/c/en/us/td/docs/routers/sdwan/command/iosxe/qualified-cli-command-reference-guide/m-logging-commands.pdf#page=5) | IOS XE, polecenia logowania zdarzeń | kontekst wierszy tekstu | nie opisuje wszystkich rodzin |
| [PCAPNG](https://www.ietf.org/archive/id/draft-ietf-opsawg-pcapng-04.html) | draft 04 | sekcje i źródła czasu | projekt dokumentu, kontrola danych w pliku |
| [PCAP](https://www.ietf.org/archive/id/draft-ietf-opsawg-pcap-09.html) | draft 09 | format zapisu i typ łącza | projekt dokumentu, możliwe nieznane wartości |

## Dalsze źródła pogrupowane według zastosowania

Przegląd z 16 grudnia 2026 r. obejmuje też odsyłacze w poniższych dokumentach. Każdy z nich zestawia konkretny kontrakt lub wersję z zastosowaniem i ograniczeniami.

- [KSC i źródła krajowe](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/docs/KSC_PL.md) obejmują relacje ELI, sektor energii, akty wykonawcze, daty wejścia w życie, kwalifikację, wykazy i wymagane dowody.
- [Windows i dostęp przez tunele](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/docs/VPN_PL.md), [pomiary](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/docs/POMIAR_PL.md) i [HTTPS](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/docs/INTERNET_PL.md) obejmują źródła Windows, producentów klientów i Cloudflare. Dostęp do dokumentacji nie potwierdza działania połączenia. [Wersje SDK i wyniki analizy importów](COMPATIBILITY.md) rozdzielają importy statyczne i test na maszynie.
- [Obsługa plików](IMPORT_PL.md) określa obsługiwane podzbiory formatów i sposób postępowania z brakami. [Odzyskiwanie](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/docs/ODZYSKIWANIE_PL.md), [ochrona kryptograficzna](BEZPIECZENSTWO_PL.md) i [podpis aktualizacji](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/docs/PAKIETY_PL.md) opisują formaty, algorytmy i granice zaufania.
- [Skład i licencje](LICENCJE_PL.md) oraz [budowa](BUILD.md) obejmują teksty dostawców, biblioteki natywne, Rust, LLVM-MinGW, Lato, Unifont i zasoby Windows. W paczce `SBOM.cdx.json` i `THIRD_PARTY_NOTICES.txt` identyfikują konkretną wersję każdego składnika i jego źródło. Pełne teksty dołączono w `LICENSES` i w aplikacji.
- [Wyniki badań](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/TEST_REPORT.md) oraz [decyzje](../DECISIONS.md) oddzielają obserwacje ze stanowiska od założeń i wersji odrzuconych po pomiarach.
