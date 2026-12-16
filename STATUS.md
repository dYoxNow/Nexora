# Nexora 1.0 · stan projektu

## Praca wstrzymana 16 grudnia 2026 o 19.19 CET

Właściciel poprosił o zakończenie sesji i udostępnienie plików w repozytorium. Do opiniowania udostępniono P63, 1.0.0-rc.1. [Pobieranie](README.md), [wyniki](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/TEST_REPORT.md) i [warunki odbioru](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/RELEASE_CHECKLIST.md). Pomiary zatrzymano. Bez dopuszczenia produkcyjnego.

Po otrzymaniu uwag zachować dotychczasowe dowody. Źródła EXE w rewizji `45f21a7`. W katalogu roboczym materiały P63 znajdują się w `.work/portable/p63`, `.work/books63`, `.work/transfer63b` oraz `.work/reportScale63`. Niezależny odczyt dużego zestawu pozwala na wznowienie przez `validation/report_scale.py --resume`. Test wielogodzinny wymaga nowego pełnego przebiegu. Pełny odbiór wymaga osobnego sprawdzenia zakresu z §19. Wyniki w `validation/results/p63` dotyczą punktu kontrolnego. Pliki bezpośrednio w `validation/results` są historyczne dla P62. Program i dokumenty zostały spakowane do oceny poza procedurą zatwierdzenia wydania. Nie zmieniono warunków zatwierdzenia.

## 16 grudnia 2026

Wersja 1.0.0-rc.1. Trwa odbiór. Ograniczenia z [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) blokują wydanie produkcyjne. [Specyfikacja](docs/SPEC_PL.md) obejmuje uzgodnioną zmianę zakresu. Pełny lokalny dziennik sprzed pierwszej publikacji i wyniki z rzeczywistych sieci pozostają wyłącznie na stanowisku testowym.

| Obszar | Stan i dalsza weryfikacja |
|---|---|
| A–B. Fundament | Windows x64, narzędzia Rust, lokalne API, parser XML, odczyt portów i graf. Dokumentacja w [BUILD](docs/BUILD.md) i [IMPORT](docs/IMPORT_PL.md). |
| C. Dane | SQLite 2, migracje, rewizje, dokumentacja częściowa, załączniki, odzyskiwanie i szyfrowanie. Sprawdzone scenariusze procesów oraz niezależny odczyt są w [raporcie](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/TEST_REPORT.md). |
| D. Analiza | Projekcje L2/L3, sprzeczności, reguły O&M, dokumentacja KSC i routerów, import sześciu rodzin konfiguracji. Oddzielono niepełne dane i brak podstaw do oceny. |
| E. Aplikacja | Interfejs PL/EN, projekty, pięć głównych widoków, inspektor, ustawienia, integracje i licencje. Przebiegi syntetyczne w `validation/ui`. |
| F. Raporty | 18 szablonów, wspólny model ekranu i druku. Testy niezależne CSV, XLSX, HTML, obrazu, PDF i rewizji. |
| G. Weryfikacja | P59 usuwa osobną integrację z systemem monitorowania. P60–62 obejmują ochronę pamięci, testy interfejsu i TLS po potokach. Trwa powtórzenie odbioru na jednym EXE. |
| Dokumentacja | [Obsługa PL](docs/INSTRUKCJA_PL.md) i [EN](docs/GUIDE_EN.md), [architektura](docs/ARCHITECTURE.md), [źródła](docs/SOURCES.md), [ochrona](docs/BEZPIECZENSTWO_PL.md) i [porównanie SDK](docs/COMPATIBILITY.md). |
| H. Dystrybucja | D3D12, 263 pozycje SBOM. P62 ma pełną kontrolę narzędzi i źródeł. Wymaga potwierdzenia na czystych Windows 10 i 11. |

## Kontynuacja

1. Korzystaj z gałęzi `main` i uruchom polecenia z [docs/BUILD.md](docs/BUILD.md). Pliki narzędzi, ustawienia maszyny i magazyny poświadczeń nie wchodzą do repozytorium.
2. Przed kolejnym przebiegiem odczytaj [plan](PLAN.md), [decyzje](DECISIONS.md), [raport](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/TEST_REPORT.md) i ograniczenia. Rejestruj SHA-256 badanego EXE, parametry, stan i czas próby. Przechowuj wyniki w nowych katalogach. Nie nadpisuj dowodów.
3. Na stanowisku użytkownika stosuj wyłącznie lokalny odczyt pasywny. Próby wymagające zachowania prawdziwego urządzenia, systemu lub zewnętrznego połączenia pozostają osobne. Nie publikuj plików lokalnego audytu, dzienników, zrzutów okien, ścieżek użytkownika ani indywidualnych danych konfiguracyjnych.
4. Odwołania do Pxx i katalogów w raporcie oznaczają wcześniejsze przebiegi, a nie dołączone do Git pliki. Aktualizacja EXE wymaga ponownego odbioru na skrócie przeznaczonym do dystrybucji.
