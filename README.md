# Nexora 2.0 · przegląd sieci z plików

Nexora porządkuje informacje o urządzeniach, pokazuje ich połączenia i porównuje kolejne przeglądy obiektu. Wersja Portable dla Windows x64 działa z lokalnym plikiem projektu `.nexora` i nie wymaga instalacji sterownika ani uprawnień administratora.

## Pierwszy przegląd

1. Rozpakuj archiwum i uruchom `Nexora.exe`. Wybierz **Otwórz DEMO** lub naciśnij **F5**. Dwa przykładowe przeglądy po 28 urządzeń działają w pamięci.
2. Wybierz **Hosty**, aby zobaczyć usługi, źródła i uzasadnienie klasyfikacji. W **Mapie** sprawdź podsieci L3 i dostępne informacje o sąsiedztwie L2.
3. W **Przeglądach** porównaj daty, zapisz wzorzec lub wygeneruj raport PDF, CSV albo JSON. Na własnych danych zacznij od **Nowy** i zaimportuj plik w widoku **Skan**.

[Instrukcja po polsku](docs/INSTRUKCJA_PL.md) zawiera przykład CSV, opis migracji projektów i skróty klawiaturowe.

## Zakres wersji offline

Interfejs otwiera pliki CSV, XLSX, PCAP i PCAPNG. Nie wysyła pakietów, nie uruchamia przechwytywania ani nie odpytuje urządzeń. Brak wpisu w pliku oznacza „Nie sprawdzono”. Dane DEMO są syntetyczne. Pliki projektu i raporty mogą zawierać adresy, nazwy oraz szczegóły infrastruktury. Przechowuj je w chronionym katalogu.

Nexora nie wymaga Nmapa ani Npcapa. W archiwum Portable znajdują się wykaz składników `SBOM.cdx.json`, informacje o pochodzeniu `THIRD_PARTY_NOTICES.txt` i teksty w `LICENSES/`.

## Dla osób rozwijających program

W repozytorium znajdują się [specyfikacja 2.0](docs/SPEC_V2_PL.md), [opis architektury](docs/ARCHITECTURE.md), [instrukcja budowania](docs/BUILD.md) i [wykaz materiałów](docs/LICENCJE_PL.md). Kod silnika z kroku 4 pozostaje odrębny od interfejsu offline. Weryfikacja wydania obejmuje kompilację i testy na Windows, dane syntetyczne oraz pliki lokalne. Odbiór w czynnej sieci pozostaje otwarty.

[Archiwum 1.x](https://github.com/dYoxNow/Nexora/tree/v1.0.0-rc.1-archive) zachowuje poprzednią aplikację i jej dokumentację.
