# Wymiana danych i ograniczenia parserów

> Dokument dotyczy archiwalnej wersji 1.x. Bieżące działanie opisuje [instrukcja 2.0](INSTRUKCJA_PL.md).

## Przygotowanie

Wybierz projekt, domenę obserwacji i typ danych. Jedna domena opisuje jeden zakres odpowiedzialności. Dwa identyczne prefiksy w dwóch obiektach wymagają oddzielnych domen. Przed przekazaniem plików usuń sekrety i niepotrzebne dane osobowe. Parser odrzuca m.in. popularne nazwy pól uwierzytelniania i wybrane sygnatury haseł, ale nie rozpozna dowolnego sekretu umieszczonego w polu opisu. Materiały załączone jako dowód przechowuje w oryginale. Poufny załącznik wymaga szyfrowania.

* Czas obserwacji `at` podawaj w milisekundach od początku epoki Unix lub w RFC 3339 ze strefą. Dla dat obowiązuje RRRR-MM-DD. Brak czasu wyklucza bieżącą korelację zależną od TTL. Data importu nie jest zamiennikiem pomiaru.
* W `from`, `to` i `device` stosuj UUID lub jednoznaczne oznaczenia majątkowe i chassis ID z tej samej domeny. Rozstrzygaj przynależność do obiektu u źródła. Nie opieraj identyfikacji na adresie, nazwie lub producencie. Rozdziel adresy wielowartościowe średnikiem.
* Nazwy techniczne można powiązać profilem kolumn. Lista pól i etykiet jest w arkuszu „Słownik pól” i pliku [fields.tsv](../assets/fields.tsv). Profile należą do lokalnych ustawień. Pozycje źródłowe identyfikuje projekt, domena, typ, SHA-256 i tam, gdzie dotyczy, profil powiązania. Identyczny import pliku nie powinien powielać rekordów.
* CSV Excel PL używa UTF-8 z BOM i średnika. Uniwersalny używa UTF-8 bez BOM i przecinka. Są też tabulator i pionowa kreska. TXT i TSV mogą zawierać taką samą tabelę. Pierwszy wiersz to nagłówki. Wczytuj identyfikatory jako tekst. Samo otwarcie CSV w arkuszu może zmienić typ, datę, zera wiodące lub wielkie liczby. Narzędzie zapisuje pola w cudzysłowach. Własny format OTREG1 chroni komórki narażone na interpretację formuły apostrofem. Jeśli tekst zaczynał się od apostrofu, zapisuje go podwójnie. Usuwa pojedynczy znak ochronny wyłącznie w oznaczonym wierszu. Nie usuwaj kolumny `ot_schema`.
* W XLSX wprowadź wartości tekstowe. Dla arkusza z aplikacji nazwy techniczne są w wierszu piątym. Odczyt innych arkuszy zaczyna się od pierwszego wiersza z treścią. Podaj nazwę karty albo pozostaw pustą dla pierwszej. Eksportuj do czystego skoroszytu wartości bez formuł, hiperłączy zewnętrznych, makr i obiektów osadzonych. Własny eksport wykorzystuje tekst także wtedy, gdy treść zaczyna się znakiem równości.
* Własny eksport inwentaryzacji i sprawdzeń pozwala zmieniać wartości. Zachowaj UUID, wersję, klucze i pola systemowe. Nowy wiersz w kopii szablonu oznacz pustym UUID. Dla nowszej edycji, zatwierdzonego pola lub zatwierdzonego sprawdzenia porównaj różnice. Przyjęcie edytowanej wartości usuwa potwierdzenie tego pola. Pominięty wiersz niczego nie usuwa. Powiązania, oryginały raportów i załączniki przekazuj w pakiecie projektu. Komplet tabel z UUID ułatwia analizę poza programem.
* JSON przyjmuje tablicę obiektów lub tablicę pod kluczem `rows`, `records`, `data`, `hosts` albo `result`. Pola są płaskie. Listy mogą zawierać tylko wartości skalarne. Tabela XML ma jeden korzeń z rekordami. Każdy rekord to atrybuty lub pola tekstowe bez dalszego zagnieżdżenia. Tylko predefiniowane encje XML, bez DTD. Nmap XML ma osobny parser.
* Podstawowe limity na wejściu obejmują 128 MiB na plik, 48 MiB na JSON, 12 MiB na tekst konfiguracyjny, 512 kolumn, 200 tys. wierszy i do 3 mln komórek na tabelę, 96 MiB tekstu. Arkusz ma do 768 składników i 192 MiB po dekompresji z kontrolą ścieżek. Wiersze z błędami wymagają poprawy przed zapisem. Nie nadpisuj pliku podczas odczytu.

## Przykładowe kolumny źródeł administracyjnych

| Rejestr | Pola i interpretacja |
|---|---|
| DHCP, DNS, ARP, NDP | `name ip mac state type at vlan vrf valid_from valid_to` stosownie do źródła. Odpowiedź proxy lub następna dzierżawa unieważnia założenie stałego wspólnego urządzenia. |
| IF-MIB | `device if_index if_name if_alias lldp_port port_mac lag_id`. Odczyt nazw ifIndex, ifName i ifAlias. |
| Bridge | `device bridge_port if_index`. Oddzielny dot1dBasePortIfIndex. |
| LLDP lub CDP | `from port_a port_a_type to port_b port_b_type chassis_a_type chassis_b_type ttl window at`. Czas TTL w sekundach. Odróżniaj nazwy, aliasy, numery mostów i lokalne identyfikatory. |
| FDB, VLAN | `device mac bridge_port fdb_id vlan state window at` oraz `device vlan fdb_id window`. Status dynamic, learned lub 3. Wspólny znacznik `window` wyłącznie dla tej samej migawki. |
| STP, LAG | `device port state vlan instance window` oraz `from to member port_a port_b`. Zachowaj osobne wpisy fizyczne. |
| Trasy, łącza, porty, szafy | `from to prefix next_hop interface_id metric if_metric vrf` lub `from port_a to port_b medium label`. Potwierdzenie terenowe wymaga decyzji człowieka i dowodu. |
| Przepływy | `from to port_a port_b zone_a zone_b protocol direction volume count window at`. Zadbaj o spójność kierunku źródło–cel. |

## Konfiguracje administracyjne

Program analizuje wyłącznie wybrane składniki zanonimizowanych plików dostarczonych przez operatora. Nie wykonuje treści. Zapisuje rozpoznane pola, pozycję, SHA-256, pominięcia i fragment po redakcji. Przypisz wersję i urządzenie, jeśli brak ich w materiale. Poniżej zakres sprawdzony syntetycznymi przykładami składni. Nie jest to certyfikacja konkretnego firmware.

| Profil | Zakres | Ograniczenia |
|---|---|---|
| MikroTik RouterOS | RSC, składnia eksportu tekstowego 6/7, przykład 7.16.2. Sekcje ze spacją lub ukośnikiem, kontynuacje, cudzysłowy, wybrane pola wpisów add, set, enable i disable. Łańcuchy, kolejność rozpoznanych wpisów, rodzina IP, aktywność jawna lub domyślna, listy, bridge, VLAN, NAT, usługi, logi, czas, VPN i zarządzanie L2. | Brak interpretacji skryptów i pełnej kolejności po move, usunięciach, dziedziczeniu, zmianie żywych list lub zależnościach od operatora. Nieodczytane warunki oznaczają częściowy zakres. Pole implicit nie potwierdza stanu pracy. |
| Teltonika | Tekst UCI, sekcje config, option, list i płaskie wartości typu package.section.field. Wariant słownika RutOS. | Nie importuje binarnej kopii firmware ani nie zakłada zgodności każdego modelu TSW202. |
| WAGO | Odczyty administratora PFC w UTF-8 w układzie INI, klucz–wartość, sekcja iface lub jawna tabela CSV, XML, JSON, XLSX. Pola sieci, czasu, logów i interfejsów. | Format wymiany v1 opisany poniżej. Bez obsługi archiwum WBM, projektów PLC i formatu binarnego. |
| Moxa | Eksport tekstowy NPort, sekcje INI oraz tabela ustawień v1. Parametry portów, sieć, czas i logowanie. | Bez importu zaszyfrowanych lub binarnych kopii. |
| Fortinet | Fragmenty FortiOS CLI 7.4, sekcje config, edit, set, next, end z filtrem pól. | Bez wykonywania makr i rekonstrukcji efektywnej polityki. |
| Cisco | Tekst konfiguracji IOS XE, wariant 17.x. Sekcje interfejsów, VLAN, ACL, adresacja, zegar, logi i zarządzanie. | Ograniczony słownik dyrektyw. Bez rozwijania obiektów pośrednich. |

W tabeli ustawień v1 podaj `section`, `key` i `value` w każdym wierszu albo użyj nazw ustawień jako nazw kolumn. Przykład wpisu to `Port 1`, `Baud Rate`, `9600`. W INI wpisz parametry po jednym na wiersz. Dla nieznanych wersji sprawdź nazwy w instrukcji konkretnego urządzenia. Rozpoznanie fragmentu nie potwierdza osiągalności, decyzji na całej ścieżce ani kompletności eksportu.

## Metadane PCAP i PCAPNG

Analizator strumieniowy rozpoznaje Ethernet, surowe IP, IPv4, IPv6, Linux SLL i SLL2. Rozdziela sekcje PCAPNG i identyfikatory interfejsów. Uwzględnia rozdzielczość dziesiętną i dwójkową, przesunięcie w sekundach, EPB i SPB. SPB nie zawiera czasu. Nie sumuj obserwacji różnych punktów jako unikatowych pakietów. Brak tagu nie wyklucza VLAN. Limit ramki to 2 MiB. Pierwsze 4096 sekund z danymi tworzy szczegółową oś. Rozmiar, czas i liczba odrębnych przepływów są ograniczone.

Wnioski o protokole pochodzą z metadanych źródła, typu Ethernet lub zgodności nagłówka i kontekstu. TLS nie jest automatycznie HTTPS. Dopasowanie wzorca nie świadczy o działaniu telemetrii. Analiza DNS przechowuje liczniki, bez nazw zapytań. Identyczny numer sekwencyjny i długość kolejnych segmentów z danymi są sygnałem możliwej retransmisji. Duplikaty rejestracji, offload, brak jednego kierunku, NAT, HA i krótki czas mogą zmienić obraz. Nie ustalaj całkowitej utraty ani awarii urządzenia na podstawie takiej próbki. Plik wejściowy pozostaje u operatora.


### Wybór interfejsu i arkusza

W oknie importu pojedynczego PCAP lub PCAPNG wybierz „Odczytaj interfejsy”. Program przechodzi przez strukturę pliku i liczy bloki dla każdego punktu. Sekcje numeruje od 1, interfejsy od 0 w każdej sekcji. Odczyt listy nie dodaje danych do projektu. Wskaż potrzebne punkty i sprawdź podgląd. Przy braku ograniczenia program przyjmuje wszystkie punkty osobno. Po zaznaczeniu przypisania do kolejnych audytów zachowuje numery oraz nazwę, typ łącza i jednostkę zegara w lokalnym profilu. Zmiana lub zniknięcie jednego z wymaganych opisów wymaga ponownego wyboru. Same identyczne opisy w kolejnych plikach nie potwierdzają tożsamości fizycznej karty.

W części „Arkusz, kolumny i czas obserwacji” ustaw separator albo pozostaw wykrywanie, wybierz „Odczytaj arkusze i kolumny” i wskaż arkusz. Dla każdej kolumny do zmiany podaj klucz docelowy lub pozostaw puste pole, aby ją pominąć. Zatwierdź przyciskiem „Dodaj mapowanie”. Wpisanie nazwy profilu zapisze mapowanie lokalnie po udanym scaleniu. Po zmianie pliku między odczytem struktury a przygotowaniem podglądu wybierz plik ponownie. 


## Zakres powiązań L2

`window` to identyfikator jednej wspólnej migawki. Nie powtarzaj go przy kolejnej rejestracji. Bez tej wartości tabele IF-MIB, mostu, stanu STP i uczenia są korelowane według dokładnego `at`. Nie nadawaj jednego wspólnego czasu niezależnym obserwacjom tylko po to, aby je połączyć. Źródła i oryginalne rekordy pozostają w rejestrze. W projekcji można obejrzeć, które posłużyły do wyznaczenia portu.

* Dla kolumn `port_a_type`, `port_b_type` i `port_type` numer 5 oznacza nazwę interfejsu, 1 alias, 3 MAC, 7 identyfikator lokalny. Numer lokalnego portu LLDP podaj jako `lldpLocPortNum` i mapuj na kolumnę `lldp_port` w IF-MIB. Identyfikator lokalny podtypu 7 wiąż z `local_id`. Indeks systemowy wymaga wpisu `ifindex`, numer portu mostu wpisu `bridge`. Sprzeczne przypisania wyłączają rozstrzygnięcie. `chassis_a_type` i `chassis_b_type` opisują podtyp chassis. Zgodność porównywana jest w przeciwnych kierunkach.
* Dla FDB poza `bridge_port` można podać jawnie `port` i `port_type`. Uzupełnij `l2_domain` i `vrf` we wszystkich należących do siebie tabelach. Sam taki sam numer VLAN nie może scalić odrębnych domen. Lokalny FDB ID należy do konkretnego mostu. Współdzieloną bazę opisują wiersze z różnymi VLAN i jednym FDB ID, zgodnie z [Q-BRIDGE-MIB](https://www.rfc-editor.org/rfc/rfc4363.html). Typy i odwzorowania portów opisują [BRIDGE-MIB](https://www.rfc-editor.org/rfc/rfc4188.html), [IF-MIB](https://www.rfc-editor.org/rfc/rfc2863.html) oraz [LLDP-MIB](https://www.ieee802.org/1/files/public/MIBs/LLDP-MIB-200505060000Z.mib).
* Dla kierunków FDB dopuszczane są aktualne wpisy dynamiczne typu unicast. Przy braku `ttl` aplikacja stosuje zachowawcze okno 300 sekund. Faktyczny czas starzenia mostu może być inny. Podaj go jawnie. Wygaszenie następuje z końcem okresu. TTL zerowy lub błędny nie uprawnia do rozpoznania aktualnego wpisu. Do wzajemnego sąsiedztwa wymagane są dwie zgodne obserwacje tego samego protokołu, we wspólnym kontekście i w odstępie najwyżej minuty. Jednostronna ramka PCAP nie potwierdza drugiego końca.
* W STP podaj instancję, port i przypisane VLAN. Stan inny od przekazywania w badanym zakresie wstrzymuje wnioskowanie o dalszym kierunku. Nie usuwa zarejestrowanego kabla. W razie braku wskazania VLAN stan dotyczy całego wskazanego portu w oknie. Dla członkostwa LAG użyj `device name member state`, dla zapisanej relacji między urządzeniami `from to members`. Niezależnie można podać `lag_id` przy poszczególnych interfejsach IF-MIB. Grupa nie zastępuje indywidualnych łączy fizycznych.
* Wspólna nazwa portu nie wystarcza do wyznaczenia ścieżki. Program wymaga jednego zgodnego sąsiada i spójnego kierunku po drugiej stronie. Pętle oraz obserwacje tego samego MAC na sprzecznych portach blokują takie wnioskowanie. Rozbieżności pozostają widoczne w rejestrze i na mapie. Kierunek uczenia nie stanowi testu przesyłania pakietów.


## Nmap i raporty XML

Wybierz `Integracje → Nmap / XML → Pokaż szczegóły`. Stan programu pochodzi z bieżących i maszynowych kluczy rejestru Windows (widoki 32- i 64-bitowy) albo z wybranego lokalnego pliku o nazwie `nmap.exe`. Aplikacja otwiera plik tylko do odczytu. Weryfikuje układ [PE/COFF](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format), typ pliku i spójność sekcji oraz odczytuje [metadane VERSIONINFO](https://learn.microsoft.com/en-us/windows/win32/menurc/versioninfo-resource). Nie ładuje go jako kodu ani nie uruchamia polecenia wersji. Brak pliku przy wpisie rejestru daje informację o starym wpisie. Odmowa dostępu lub niespójny plik pozostawia stan „Nie można zweryfikować”. Ręcznie wskazany plik bez wystarczających danych identyfikacyjnych również pozostaje niezweryfikowany. Przy zgodnym wpisie rejestru i poprawnej strukturze PE aplikacja dopuszcza brak wersji. Dane instalacji i zasobów mogą być błędne lub podrobione. Wykrycie nie potwierdza autentyczności pliku, sprawności instalacji, posiadania licencji, sterownika ani uprawnień. Zobacz [kwestie licencyjne](LICENCJE_PL.md).

Przycisk „Importuj XML” obsługuje jeden lub kilka raportów z jednego punktu obserwacji. Można je również upuścić w oknie programu. Wpisz domenę, porównaj podgląd i scal. Zaznaczenie przypisania dodaje ścieżki do listy miejscowych źródeł następnego audytu. Identyczną zawartość w tej samej domenie rozpoznaje suma SHA-256. Inna domena oznacza inny kontekst dowodowy. Podgląd odrzuconych plików pozwala zapisać powód w kwarantannie bez wprowadzania poprawnych wierszy z odrzuconej partii. Pliki źródłowe pozostają bez zmian.

„Folder XML” przypisuje jeden lokalny katalog do tego projektu na tym komputerze. Użyj zwykłej ścieżki na lokalnym dysku, bez dowiązań, złączy i plików oczekujących na pobranie z chmury. W otwartym projekcie aplikacja sprawdza listę, rozmiary i czasy modyfikacji plików co 12 s oraz podczas audytu. Wykrycie wymiany identycznej długości z zachowanym czasem modyfikacji może wymagać audytu albo ręcznego importu. Maksymalnie 500 raportów XML, 512 MiB łącznie i 10 000 pozycji katalogu. Po sprawdzeniu stabilności i możliwości otwarcia pliku bez równoczesnego zapisu następuje odczyt. W przypadku chwilowej blokady lub zmian ponowna próba nastąpi w następnym cyklu. Przy niepełnym lub wadliwym XML młodszym niż 8 s program również czeka. Przy dłuższych przerwach między fragmentami zapisu publikuj raport w tym folderze dopiero po zamknięciu, np. przez zmianę rozszerzenia na `.xml`. Poważne błędy są zapisywane jako wpisy kwarantanny. Kwarantanna nie przenosi i nie usuwa plików. Po zmianie projektu wybrany folder pozostaje przy poprzednim.

Obsługiwane są [raporty XML Nmap](https://nmap.org/book/output-formats-xml-output.html) w UTF-8. Import obejmuje adresy, stan i czas obserwacji hosta, nazwy, producenta interfejsu, informacje systemowe zgłoszone przez źródło oraz osobne protokoły i dokładne stany portów. Brak portu nie oznacza zamknięcia. Pole pewności dotyczy rozpoznania usługi przez autora raportu. Zwykła deklaracja `<!DOCTYPE nmaprun>` jest dozwolona. Aplikacja nie pobiera arkuszy XSL ani DTD, odrzuca zewnętrzne definicje i ignoruje wnętrze skryptów. Raport przerwany może dostarczyć wyłącznie domknięte wpisy hostów i otrzymuje ograniczony status. Wiek i kompletność danych są niezależne od wykrycia programu i stanu obserwowanego folderu.


## Ponowne użycie arkusza zwrotnego

Przed przekazaniem pliku można obejrzeć początkowe wiersze jako tabelę, przejść do następnych kolumn i wybrać wiersz, aby odczytać wszystkie pola wraz z ich kluczami. Dla CSV dostępny jest także podgląd zapisu tekstowego w wybranym formacie. Do ponownego importu zachowaj kolumny techniczne i UUID. W Excelu pozostaw pola identyfikatorów jako tekst, aby zachować zera początkowe.

Własne pliki CSV i XLSX z oznaczeniem `OTREG1` są ponownie porównywane z bieżącymi wartościami. Po decyzji o zachowaniu wersji lokalnej można później wrócić do tej samej wersji pliku i rozpatrzyć różnice. Przyjęcie zmienionych wartości unieważnia zatwierdzenia zmienionych pól. Identycznego stanu nie trzeba zapisywać powtórnie.

Osobna rewizja zachowuje wariant rejestru w historii bez kolejnego pomiaru. Można ją przeglądać, eksportować i świadomie wybrać w kreatorze raportu. Pulpit i widok pomiarów pozostają powiązane z ostatnim audytem. Przywrócenie wersji wpisu tworzy kolejną wersję i zachowuje także późniejsze obserwacje z innych źródeł.


## Konfiguracje urządzeń

W oknie importu wybierz typ pliku i urządzenie docelowe. Oba pola można przeszukiwać. Zadbaj o redakcję eksportu u źródła. Nie dawaj aplikacji kopii binarnych, sekretów uwierzytelniających ani kluczy. Dla arkusza wybierz właściwą zakładkę i skontroluj mapowanie kolumn. Kolejną zakładkę z tego samego pliku można dołączyć jako osobne źródło. Przed przyjęciem przejrzyj przykładowe ustawienia, przypisanie i ostrzeżenia.

| Wariant | Próba kontrolna | Co sprawdzić ręcznie |
|---|---|---|
| MikroTik RouterOS | RSC, sekcje i kolejność reguł | Wersję, kompletność eksportu i ustawienia domyślne pominięte w tekście |
| Teltonika | UCI | Pakiet, sekcję, wersję systemu i zależności między plikami |
| WAGO | Tekst, XML, JSON | Zgodność słownika parametrów z urządzeniem i oprogramowaniem |
| Moxa | INI, CSV, dwa arkusze XLSX | Model, indeksy portów oraz nagłówki producenta |
| Fortinet | Tekst FortiOS | Kontekst zagnieżdżonych bloków i domenę wirtualną |
| Cisco | Tekst konfiguracji | Rodzinę systemu, sekcję interfejsu i kontekst polecenia |

Lista w aplikacji oraz rozdział konfiguracji w raporcie łączą rozpoznaną pozycję z urządzeniem, plikiem, arkuszem, jeśli dotyczy, i numerem pozycji. Dla danych strukturalnych jest to pozycja w odczytanym zbiorze. Numer może różnić się od fizycznego wiersza w edytorze tekstu. Źródła mają odrębne identyfikatory. Rekordy jednego źródła są uporządkowane według pozycji. Ten sam plik z tym samym mapowaniem i przypisaniem nie powinien powielać rekordów.

Parser zachowuje rozpoznany podzbiór i ukrywa sekcje wrażliwe. Nie odtwarza całego stanu urządzenia ani efektu wykonania poleceń. Brak wpisu oznacza brak obserwacji w danym źródle. Sprawdź nieobsługiwane, niejednoznaczne i usunięte przez redakcję fragmenty przed jakąkolwiek oceną. Próby na kontrolowanych próbkach nie gwarantują interpretacji wszystkich odmian sprzętu i firmware.

