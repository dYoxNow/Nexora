# Podpisane aktualizacje danych

Format `.nexora-pack` służy wyłącznie do dostarczania treści. Nie jest formatem bazy obiektu, samym programem, instalatorem, skryptem ani podpisem Authenticode. Do przenoszenia dokumentacji służy oddzielny plik SQLite.

## Proces publikacji

1. Uprawniony wydawca przygotowuje plik UTF-8 według [przykładu](https://github.com/dYoxNow/Nexora/blob/822e6960c7d632f8a4169bff1321f4b5f25317fe/fixtures/update.json). Pozycje w kanale stanowią przyrost. Identyfikator pozycji w obrębie typu i kanału pozostaje stały w kolejnych wersjach.
2. [Narzędzie wydawcy](https://github.com/dYoxNow/Nexora/blob/822e6960c7d632f8a4169bff1321f4b5f25317fe/examples/sign-pack.rs) można uruchomić przez `cargo run --release --locked --example sign-pack -- payload.json <plik-z-32-bajtowym-ziarnem> wynik.nexora-pack`. Wymaga oddzielnie chronionego materiału prywatnego wydawcy. Nie wkładaj klucza do obszaru projektu ani do pakietu. Narzędzie odczytuje dokładnie 32 bajty materiału binarnego w odizolowanym środowisku wydawcy. Loguje tylko klucz publiczny i jego odcisk. Środowiska z HSM mogą złożyć taki sam podpis niezależnie.
3. Przekaż operatorowi klucz publiczny i odcisk SHA-256 innym, uprzednio uzgodnionym kanałem. Porównaj cały odcisk. Osoba kontrolująca plik z aktualizacją może zastąpić zawarty w nim klucz.
4. Wczytanie podglądu sprawdza poprawność podpisu i składnię. Zastosowanie wymaga dodatkowo zgodności z kluczem publicznym w ustawieniach tego komputera. Lokalna lista nie przenosi się w projekcie. Aktualizację zatwierdza operator. Deklaracje w projekcie otrzymanym od osób trzecich także wymagają oceny pochodzenia i uprawnień.
5. Wycofuj wersje od najnowszej w danym kanale. Po zmianach lokalnych wymagana jest dodatkowa świadoma decyzja. Zachowane zostają historia, poprzednie migawki, raporty i oryginał. Usunięcie klucza z listy zaufanej uniemożliwia dalsze zastosowania, nie zmienia historii.

## Warstwa wymiany

Koperta JSON ma pola `format` o wartości `nexora-pack/1`, `key`, `body` i `signature`. Ostatnie trzy są zwykłym Base64 z dopełnieniem. Zawierają kolejno 32-bajtowy publiczny klucz Ed25519, dokładne bajty JSON oraz 64-bajtowy podpis Ed25519. Podpisywane są bajty ASCII `NEXORA-PACK`, pojedynczy bajt 0, bajty `v1`, bajt 0 i całość oryginalnego JSON. Zmiana odstępów po podpisaniu narusza podpis. Weryfikacja w [ed25519-dalek 3.0.0](https://docs.rs/ed25519-dalek/3.0.0/ed25519_dalek/struct.VerifyingKey.html#method.verify_strict) używa `verify_strict` i odrzuca słabe klucze. Algorytm opisuje [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html).

* Maksimum 4 MiB koperty i do 4096 elementów. Jedna pozycja zawiera typ, identyfikator i mapę dozwolonych pól tekstowych. Nie występują ścieżki ekstrakcji, dynamiczne zapytania, kod lub skrypty wykonawcze.
* Typy `rule`, `catalog`, `translation`, `template` dodają odpowiednio wymaganie organizacyjne, sugestię katalogową, parę etykiet pól PL/EN i dodatkowy punkt checklisty. Etykiety dotyczą pól merytorycznych. Komunikaty o uprawnieniach pozostają wbudowane. Nowe reguły początkowo oczekują na decyzję o stosowaniu. Podpis nie zatwierdza obowiązku prawnego ani wyniku.
* Projekt z treścią dostarczoną przez obcą osobę jest osobnym źródłem wymagającym weryfikacji. Suma kontrolna nieszyfrowanej bazy wykrywa zmiany danych względem manifestu, nie uwierzytelnia osoby przygotowującej cały plik.
* [Testy](https://github.com/dYoxNow/Nexora/blob/822e6960c7d632f8a4169bff1321f4b5f25317fe/tests/pack.rs) korzystają z jawnych, syntetycznych wartości wyłącznie do prób jednostkowych. Nie używaj ich w publikacji.


## Obsługa w programie

1. W projekcie przejdź do **Integracje → Pakiety offline → Sprawdź pakiet**. W oknie systemowym wskaż plik. Rozwiń każdy element. Zwróć uwagę na wersję, liczbę zastępowanych wpisów, wartości zmieniane i usuwane, zakres, wydawcę i odcisk. W razie wątpliwości użyj Esc.
2. Przy pierwszej instalacji zamknij podgląd i użyj **Dodaj klucz publiczny**. Wprowadź publiczny Ed25519 w Base64. Sprawdź pełny odcisk uzgodnionym niezależnym kanałem, potwierdź i wybierz **Zaufaj kluczowi**. Wczytaj plik ponownie. Zaufanie obejmuje tego wydawcę w lokalnym profilu komputera. Skasowanie projektu nie usuwa automatycznie klucza. Służy do tego **Usuń zaufanie**.
3. **Zastosuj pakiet** wymaga prawidłowego podpisu i lokalnie zaufanego klucza. Dla każdej operacji zastępowania wpisów potwierdź porównanie. Nowsza wersja wymagania organizacji wymaga ponownego zatwierdzenia treści w **Audyty → Bezpieczeństwo → Wymagania**. Kiedy tworzysz dowód z ustalenia, pole wersji reguły jest wstępnie wypełnione. Uzupełnij je również w ręcznie dodawanych dowodach do reguł organizacji.
4. Sprawdź skutek w katalogu urządzeń, formularzach wpisów, wyborze kolumn i **Audyty → Sprawdzenia → Szablony**. Nową czynność dodaje się do wybranego przeglądu, każdy wynik trzeba potwierdzić osobno. Własne nazwy kolumn w CSV i XLSX zachowują stabilne klucze wymiany. Widok edycji pokazuje też klucz przetłumaczonego pola własnego.
5. Przy wycofaniu sprawdź liczbę przywracanych i wycofywanych wpisów. Rozwiń zmienione pozycje i oceń każdą wartość. Potwierdzenie dotyczy także zmian lokalnych. Wykonaj kopię, jeśli te zmiany mają pozostać dostępne poza historią. Wpisy z odwołaniami zachowują UUID i stan wycofania. Utworzone wcześniej aktywa i punkty przeglądu pozostają w dokumentacji. Cofnięcie tłumaczenia przywraca poprzednią nazwę lub techniczny klucz, wartość pola pozostaje zapisana.
6. Przy otwieraniu pełnej dokumentacji aplikacja sprawdza podpis każdego zachowanego oryginału, tożsamość wersji, kanał, klucz publiczny, powiązania UUID i integralność bloków. Kontrola historii nie dodaje wydawcy do listy zaufanej. Aliasy interfejsu pochodzą z treści podpisanego oryginału powiązanego z aktywnym wpisem. Import częściowy bez historii podpisów nie włącza tych aliasów.

Odtwarzalna próba `scripts/Test-Updates.ps1` z parametrem `-VerifyPublisher` wykorzystuje opublikowane, syntetyczne wartości testowe. Podpisuje przykład narzędziem wydawcy, weryfikuje go niezależnie za pomocą libsodium i sprawdza działanie aplikacji w oddzielnym profilu. Nigdy nie dodawaj tego klucza do zaufanych wydawców w użytkowanym profilu.

