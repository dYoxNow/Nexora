# Rejestr decyzji

1. Jeden projekt aplikacji w Cargo Workspace. Biblioteka wewnętrzna dzieli domenę, odczyt systemowy, źródła, topologię, audyt, przechowywanie, dokumenty i UI. Walidacja terminalowa korzysta z tych samych funkcji co GUI. Brak automatycznej komunikacji z infrastrukturą.
2. Trwałe identyfikatory są niezależne od indeksów grafu i nazw. Zakres audytu zamrażamy według GUID, bieżące ifIndex i LUID trzeba zweryfikować. Rekord obserwacji nie jest automatycznie potwierdzonym aktywem.
3. Nie gramy roli instalatora. Narzędzia deweloperskie i testowe pozostają poza paczką. Biblioteki natywne wymagają oceny licencyjnej i sprawdzenia importów EXE. Nie stosować na produkcji pliku z niezweryfikowaną dystrybucją.
4. Odseparowany projekt lokalny i katalog prywatny. Dane ekranu używanego do dokumentacji i pomiarów publicznych muszą pochodzić z DEMO. Nie przechowywać treści sieciowej, wyników z żywej sieci w logach ani danych wdrożenia w paczce.
5. Status PASS wymaga sprawdzenia skutku. Automatyczny test biblioteki, wykonanie CLI i test ścieżki GUI są odrębnymi dowodami. Nie zastępować wymaganych fizycznych stanowisk symulacją.

6. Dla próby printpdf 0.13.2 (bez funkcji domyślnych) zbudowano 3 strony A4, automatyczny podział 90 rekordów, miniaturową mapę i osadzoną czcionkę. Poppler i pypdf poprawnie interpretują tekst, wynik 348 494 B. Próba wykazała dodatkowe słowniki metadanych z datami zerowymi i polem PDF/X oraz 89 pozycji w samodzielnym drzewie normalnych zależności licząc program testowy. Finalny model stron ogranicza się do prostych figur, osadzonych glifów i obrazów. Przyjmujemy osobny wąski zapis PDF z ttf-parser i flate2, pełną kontrolą pól metadanych i ponownym użyciem skompresowanych fontów. Kwalifikacja wymaga niezależnego odczytu, wyrenderowania i porównania z podglądem.


## Budowa Portable i skład z 16 grudnia 2026

* Kompilacja Rust dla ABI MSVC x64. Próba ze statycznym Microsoft CRT wykazała w mapie elementy libcmt, libvcruntime i libucrt. Zgodnie z ograniczeniem projektu pozostaje kompilacją techniczną. W paczce jest przewidziana wyłącznie ścieżka `scripts/Build.ps1`. Uruchomienie przez otwarty kod MinGW-w64, API systemowego UCRT, pomocniczy symbol stosu compiler-rt oraz własny deskryptor ABI. Linker rust-lld i clang z LLVM-MinGW do modułów C. Bez dołączania dystrybuowanych osobno bibliotek kompilatora Microsoft. Wynik to jeden EXE. Szczegóły w `docs/BUILD.md`.
* Zależność od prywatnego zestawu kontraktów UCRT oraz różne sterowniki grafiki pozostają istotnymi ryzykami zgodności. Każdy połączony EXE sprawdza się przez test rzeczywistych wątków, TLS, rozwijania stosu, SQLite i eksportu danych licencyjnych, a następnie przez działanie użytkowe i przez macierz czystych systemów. Te etapy są niezależne. Pomyślne wykonanie pierwszych nie zastępuje testu na innej instalacji Windows.
* Zbioru źródeł i plików dystrybucyjnych nie należy mylić z materiałami generowanymi przez PowerShell i Cargo w trakcie budowania. Pełne mapy linkera i strumień diagnostyczny Cargo zawierają ścieżki komputera. W dystrybucji umieszczane mogą być wyłącznie zweryfikowane podsumowania i manifesty.
* Dane użytkownika nie są częścią testów archiwum licencyjnego. Narzędzia walidacyjne działają rozłącznie od programu. Producent aplikacji nie udziela za ich pośrednictwem opinii prawnej ani licencji na korzystanie z innych produktów.


## Pomiary w oknie i alokacja D3D12

Wprowadzono dwie niezależne ścieżki pomiarowe w pliku Release. `--verify-performance` tworzy powtarzalne wejście (CSV urządzeń i niepotwierdzonych torów z UUID v5 i datą), przechodzi przez parser, rejestr, graf, układ, grupowanie, eksport, zapis i pełne odczytanie. `--verify-ui` ładuje kopię tego projektu w osobnym profilu. Zegar startu wykorzystuje czas utworzenia procesu z [GetProcessTimes](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes) i [precyzyjny czas systemowy](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-getsystemtimepreciseasfiletime). Punkt pomiarowy stanowi następująca po rysowaniu ramka wejściowa interfejsu. Dla czasu pomiędzy kolejnymi ramkami zastosowano zegar monotoniczny. Ruch myszy jest podawany do egui, a zmiana środka kamery weryfikowana w każdej klatce. Podczas pomiaru wyłączone jest zbieranie listy kontrolek i zapisywanie obrazów. Pamięć to [WorkingSetSize, PeakWorkingSetSize i PrivateUsage](https://learn.microsoft.com/en-us/windows/win32/api/psapi/ns-psapi-process_memory_counters_ex). Zapisujemy też [licznik cykli](https://learn.microsoft.com/en-us/windows/win32/api/realtimeapiset/nf-realtimeapiset-queryprocesscycletime) bez przeliczania go na sekundy. Różnica CPU 0 ms może wynikać z rozdzielczości licznika.

Pierwsza próba ujawniła ciągłe wprowadzanie pustego zdarzenia modyfikatorów w procedurze QA. Usunięto je w klatkach bez wejścia. Po zmianie w fazie spoczynku został jeden odczyt kończący pomiar. Druga obserwacja dotyczyła rezerwacji pamięci. Zamiast domyślnych bloków wydajnościowych wybrano `MemoryHints::MemoryUsage`, 16 384 deskryptory zasobów zamiast miliona oraz jedną klatkę zadanego wyprzedzenia. Przejrzano [ustawienia urządzenia wgpu 30.0.2](https://docs.rs/wgpu/30.0.2/wgpu/type.DeviceDescriptor.html), kod `wgpu-types` (limits.rs), `wgpu-hal` (alokacje DX12, device.rs) i `egui-wgpu` 0.38.1 (setup.rs). Dla nowego okna 1366 × 724 z pustym projektem na zintegrowanym AMD badana pamięć robocza po ustaleniu kolejno 376,6, 184,3 i 154,3 MiB. Ostatni pomiar powtórzono w tym samym profilu uzyskując 154,5 MiB. To obserwacja dla tej maszyny i kolejnych wersji testowych. Próg 200 MB dla laptopa z dokumentu nadal wymaga testu na wskazanej konfiguracji.


### D3D12 jako renderer pliku Portable

W seriach po trzy przebiegi każdej wielkości na tym samym RX 7800 XT wariant OpenGL dawał mniejszy plik (28 556 800 B przy 33 188 864 B D3D12 w tej wersji) i krótszy czas do pierwszego okna. W pomiarze pustego projektu miał jednak 203,71 MiB pamięci prywatnej, D3D12 zużył 107,96 MiB. Ruch na mapie 500 elementów dawał p95 31,91 ms i 7,11 ms odpowiednio. Zintegrowany układ AMD uzyskał z D3D12 p95 7,06 ms i medianę 136,87 MiB pamięci prywatnej. Dane zarejestrowano przy pracy w tej samej sesji systemowej na komputerze stacjonarnym. Wybór oparto na płynności, pamięci i wyniku próby iGPU. Nie zaobserwowano dodatkowej zgodności, która uzasadniałaby dostarczenie drugiego EXE. Oddzielny przebieg na czystych Windows i przez RDP wymaga właściwego środowiska. Odniesienie do prób p19 i p20 znajduje się w `TEST_REPORT.md`.


## Zakres sieci po 16.12.2026, 16.50 CET

Późniejsze polecenie użytkownika wycofało integrację z systemem monitorowania. Zmiana dotyczy klienta API, dedykowanego formatu, przechowywania opcji, poświadczeń, przykładów i testów. Wspólny import płaskich tabel pozostaje dostępny. Jedyny wyjątek sieciowy w audycie to opcjonalna kontrola jednego celu HTTPS. Jedyna ścieżka tworzenia gniazda w aplikacji wymaga jawnego interfejsu. Właściwe testy reguł celu i WAN są częścią odbioru.

Wskazówka sterownika VPN, wybór operatora i tożsamość sieci są trzema odrębnymi informacjami. Klient nie otrzymuje ani nie przechowuje konfiguracji połączenia. GUID może przetrwać zmianę obiektu. Nie mylimy [identyfikatora sesji logowania użytkownika RASCONN](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/legacy/aa376725%28v%3Dvs.85%29) z NET_LUID. Każde okno tunelu ma własną domenę obserwacji, chyba że operator poda numer dla tej samej, jednoznacznej sieci. [Instrukcja i źródła](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/docs/VPN_PL.md).


## P62, 16 grudnia 2026

1. GitHub zawiera aktualną gałąź główną od stanu po zmianie zakresu. Wcześniejsza lokalna historia i wyniki z rzeczywistych sieci pozostają wyłącznie na stanowisku. Do kolejnych zmian używamy zwykłych commitów i publikacji bez przepisywania historii.
2. W projekcie chronionym hasło i materiał klucza zajmują osobne strony z blokadą Windows. Nie ma klucza wspólnego dla użytkowników. [Ochrona dostępu](docs/BEZPIECZENSTWO_PL.md) opisuje rozdzielenie buforów i ograniczenia pamięci.
3. Do powtarzalnych prób TLS wybrano prawdziwą wymianę kryptograficzną między dwoma procesami przez potoki. Certyfikat i zaufanie testu mają własny, izolowany zakres. Potwierdzenie działania połączenia na karcie sieciowej wymaga oddzielnej próby.
4. Przy braku czystych systemów porównano importy z trzema zestawami SDK. Wynik [analizy statycznej](docs/COMPATIBILITY.md) wyznacza elementy do ponownego zbadania. Wymagania wykonania na czystych systemach pozostają zablokowane.
5. Dla tej kompilacji zapisujemy wyniki według SHA-256 EXE. Oddzielnym dowodem jest sprawdzenie pliku po rozpakowaniu. Skorygowane odwołanie w teście raportów wykorzystuje nazwę źródła, dzięki czemu dodanie tabeli do raportu nie zmienia celu testu.
