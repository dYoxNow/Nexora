# Architektura Nexora

**Granica wdrożenia** obejmuje pojedynczy plik wykonywalny Windows x64. Projekt w Cargo Workspace zawiera bibliotekę Rust i aplikację okienkową. Obsługa dysku, projekcja topologii, generowanie dokumentów i analizy działają w tym samym procesie. Nie ma procesu serwera, konta aplikacji, wbudowanej przeglądarki ani usługi telemetrycznej. Jedyna operacja wymagająca opcjonalnego podniesienia uprawnień ma osobną ścieżkę startową pomocnika obserwacji. Pomocnik nie zawiera interfejsu do wykonywania arbitralnych poleceń.

## Jak odtworzyć wynik audytu

```text
Wybrane GUID + profil lokalny + materiały operatora
               │
       zamrożenie zakresu i czasu
               │
      ┌────────┴────────────┐
  tabele Windows       import z kontrolą zakresu
  i okna liczników     wersja, skrót, domena
      └────────┬────────────┘
         rejestr i dowody ───► konflikty, pytania terenowe
               │
     projekcje L2/L3 i reguły O&M
               │
    migawka i wersje reguł ───► porównanie z wcześniejszą migawką
               │
      model dokumentu ────────► ekran, HTML, JSON, XLSX, CSV
               │
       strony i operacje ─────► podgląd, PDF, druk GDI
               │
     oryginał PDF i skrót w projekcie
```

Przy audycie istniejącego projektu zacznij od identyfikatora migawki, numeru rewizji, pola `cutoff` i stanu `incomplete`. Odczytaj wersje reguł, identyfikatory źródeł i przypisania domen. Dla każdej relacji porównaj zakres, datę, rodzaj dowodu i wskazany port. Dopiero potem porównaj operacje stron i skrót PDF. Odczyt aktualnego rejestru może dać inne wartości po późniejszych zmianach.

## Przewodnik po kodzie

| Obszar | Odpowiedzialność i punkty wejścia w repozytorium |
|---|---|
| Start | `src/main.rs` rozdziela otwarcie programu lub projektu, kontrolowany tryb GUI do weryfikacji, polecenia wsadowe i pomocnika Pktmon. `src/batch.rs` obsługuje m.in. projekt DEMO, odczyt lokalny i próby odbiorowe. |
| Interfejs | `src/desktop/mod.rs` utrzymuje stan okna. `shell`, `skin`, `icons`, `projects` i `dashboard` realizują nawigację. `inventory`, `inspect`, `audits`, `library` i `map` korzystają z identyfikatorów domenowych. `index` przygotowuje etykiety, indeksy wyszukiwania i grupy. |
| Model | `src/domain.rs` definiuje m.in. Project, Register, Source, Asset, Evidence, Record, Attachment, Snapshot i ReportRef. `src/catalog.rs` i `assets` określają słowniki pól i ról. Dane bazowe, projektowane, obserwowane i zaakceptowane mają odrębne miejsca. |
| Lokalny system | `src/system` obejmuje IP Helper, WinSock, zakres, drukowanie, pliki, metadane Nmap, pamięć chronioną i opcjonalne operacje. W bibliotece obowiązuje `deny(unsafe_code)` z wyjątkiem warstwy systemowej. Podczas audytu kodu sprawdź też niezależne pliki `native` i `build.rs`. |
| Tunele | `src/vpn.rs` klasyfikuje sugestie i oblicza pokrycie tras w obrębie przedziału. `desktop/run/tunnels.rs` zbiera deklarację operatora. `desktop/audits/network/tunnels.rs` przedstawia odczyt z migawki. |
| Źródła | `src/sources` oddziela XML, dane administracyjne, tabele, konfiguracje, obserwację katalogu i nagłówki pakietów. Identyczność źródła i decyzje operatora są sprawdzane przed scaleniem. [Obsługiwane formaty](IMPORT_PL.md). |
| Graf | `src/topology` buduje relacje i zachowuje źródła. `switching` obejmuje porty i domeny FDB. `presentation` realizuje projekcje. `layout` przechowuje algorytmy i indeks przestrzenny. |
| Analiza | `src/audit/run.rs` definiuje etapy i plany raportów. `operations` oblicza wnioski eksploatacyjne, `perimeter` ocenia zakres dowodów dostępu i ochrony routerów, `rules` obejmuje wymagania, `changes` porównania, `metrics` wskaźniki i `templates` checklisty. |
| Trwałość | `src/storage/mod.rs` zapisuje wersjonowane elementy i manifest. `session` prowadzi ścieżkę zapisu i odzyskiwania. `settings` przechowuje stan lokalny. `crypto` chroni bloki, `recover` weryfikuje dziennik, `exchange` obsługuje przekazanie danych, `pack` sprawdza aktualizacje. |
| Dokumenty | `src/reports/mod.rs` tworzy Document, `pages` wylicza podział i operacje, `pdf` zapisuje PDF, `typeface` obsługuje glify, `vector` formaty grafu, a `archive` odczyt historycznych edycji. |
| Skład aplikacji | `src/notices.rs` weryfikuje osadzone wykazy licencji. `scripts/Collect-Licenses.ps1` przygotowuje teksty i SBOM. `scripts/Build.ps1` kontroluje środowisko, wynik linkowania oraz zasoby Windows. |

## Zasady spójności

**Tożsamość.** UUID identyfikuje rekord. Źródło i domena określają kontekst. Rewizja aktywa jest odrębna od rewizji projektu oraz numeru raportu. `Asset.observations` grupuje osobne dowody dla każdego pola z czasem zdarzenia, czasem importu, autorem i siłą dowodu. Identyfikator w grafie petgraph jest lokalny dla projekcji. Trwałe pozycje i relacje wskazują UUID. Sam IP, nazwa, OUI, powtarzalny MAC czy wspólny czas odczytu nie wystarczają do automatycznego zatwierdzenia tożsamości.

**Zakres.** Lista kart służy wyłącznie do wyboru. `audit::run::freeze` weryfikuje bieżącą tożsamość i adresację. Tabele, punkty końcowe i liczniki przechodzą przez filtr przypisania. Utrata źródła nie rozszerza wyboru. Gniazda wildcard, dane niejednoznaczne, obserwacje z różnych przedziałów oraz jawne domeny [VPN](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/docs/VPN_PL.md) wymagają osobnego traktowania. Widoczność licznika interfejsu nie dowodzi kompletnego odczytu ruchu za nim. [Granice pomiaru](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/docs/POMIAR_PL.md).

**Topologia.** Obserwacja protokołu, dokumentacja, ścieżka osiągalności i potwierdzony kabel są różnymi obiektami logicznymi. Przy korelacji FDB liczą się przełącznik, mapowanie portu mostu do interfejsu i właściwy identyfikator bazy przekazywania. Kolejny znany przełącznik może zawęzić najbliższy spójny port. Za nieznanym portem pozostaje segment z pytaniem terenowym. Zmiana układu, zaznaczenia, grupowania i przybliżenia nie nadaje relacji wyższej siły dowodowej.

**Praca w tle.** `desktop/jobs.rs` rozdziela dwie kolejki. Dwóch pracowników czyta, przelicza i przygotowuje podglądy przy limicie 12 oczekujących zadań. Jeden pracownik obsługuje operacje zapisu z kolejką 10 zadań. Kanał wyników ma 32 miejsca. Zgłoszenie korzysta z `try_send`. Zmiany postępu wyzwalają przerysowanie. Anulowanie jest kooperacyjne, więc czas reakcji zależy od granicy wykonywanej operacji. Po odcięciu migawki plan raportów może zostać wznowiony na utrwalonym stanie.

**Trwałość.** SQLite w schemacie 2 przechowuje tabelę `meta`, tabelę `item` i indeks zakresu. Pojedynczy element ma limit 160 MiB, manifest 96 MiB, liczba części 250 000. Plik i całkowite dane mają niezależne ograniczenia po 1 GiB. Importery nakładają własne limity. Skróty zapisanych i rozkodowanych bloków mają różne znaczenie. Ochrona kryptograficzna działa przed SQLite. Starszy format jest przenoszony do kopii, a przy zmianie wersji klucza chronionego stosowana jest nowa sól. [Szczegóły zapisu](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/docs/ODZYSKIWANIE_PL.md) i [model ochrony](BEZPIECZENSTWO_PL.md).

**Prezentacja i dowody.** Rejestr w migawce oraz mapę należy czytać ze stanu tej migawki. Oryginał raportu i jego model są wskazywane skrótami. Eksport danych roboczych może zawierać nowsze wartości. Rewizja zatwierdzona pozostaje dostępna po utworzeniu kolejnej. Drukarka lub jej sterownik mogą dodać własne metadane. Do przekazywania oryginału służy eksport PDF bez pośrednictwa sterownika.

## Zależności i kontrola zmiany

Zestaw wydaniowy to Rust Stable dla `x86_64-pc-windows-msvc` i eframe z wgpu na D3D12. Wariant glow z OpenGL służy do porównań. Natywny rozruch i sposób linkowania opisuje [dokument budowy](BUILD.md). Konsekwencje dla kompatybilności opisano w [porównaniu importów](COMPATIBILITY.md). Narzędzia walidacyjne Python i PowerShell pozostają poza wymaganiami uruchomienia EXE.

Przy zmianie modelu dodaj przypadek migracji i odczyt niezależny. Przy zmianie reguły podnieś jej wersję i sprawdź przypadek pozytywny, negatywny oraz brak danych. Przy zmianie układu raportu porównaj wszystkie reprezentacje z bazą. Przy zmianie zależności sprawdź transytywny graf, skład natywny, [licencje](LICENCJE_PL.md) i nowe osadzone zasoby. Zmiana pliku EXE wymaga ponownego odbioru na końcowym SHA-256.
