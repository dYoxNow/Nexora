# Ochrona danych i granice zaufania

> Dokument dotyczy archiwalnej wersji 1.x. Bieżące działanie opisuje [instrukcja 2.0](INSTRUKCJA_PL.md).

Przegląd techniczny z 16 grudnia 2026 r. obejmuje aplikację Windows 1.0.0-rc.1 i format projektu 2. Kontrole programu pomagają ograniczyć ryzyko w pracach O&M. Zakres dostępu do dokumentacji, zarządzanie stanowiskiem, retencja i przekazywanie haseł leżą po stronie organizacji.

## Przed zebraniem danych

1. Zweryfikuj źródło EXE i porównaj SHA-256 z wartością otrzymaną niezależnym kanałem. Lokalny plik z sumami wykrywa m.in. niekompletną kopię. Osoba mogąca podmienić cały katalog może też podmienić sumy. Kandydat P62 nie ma podpisu Authenticode.
2. Pracuj w sesji standardowego użytkownika na zaufanym systemie. Wybierz lokalny katalog z ograniczonym dostępem, także dla kopii. Przy przenoszeniu używaj nośnika z ochroną odpowiednią do klasy informacji. Sprawdź synchronizację Pobranych, kopie systemowe i lokalizację awaryjną.
3. Dla dokumentacji poufnej zaznacz szyfrowanie podczas tworzenia projektu. Szyfrowanie jest opcją i zwykły plik projektu pozostaje jawny. Użyj unikalnej, długiej frazy. Minimum dla nowego hasła wynosi 15 znaków, granica to 1024 bajty UTF-8. Nie wprowadzaj haseł do urządzeń, kluczy prywatnych, PIN, PUK, ciągów autoryzacji lub danych logowania do opisów, zrzutów i załączników. Usuń je przed importem. Ograniczony parser konfiguracji nie może zagwarantować rozpoznania każdego sekretu.
4. Odłączone kopie starszych wersji mogą mieć inne hasła lub pozostawać jawne. Zmiana zabezpieczeń nie zmienia tych kopii. Procedurę przechowywania hasła poza plikiem i odtwarzania kopii sprawdź przed pierwszym użyciem w terenie. Brak hasła oznacza brak drogi odzyskania treści w programie.

## Lokalizacja informacji

| Zasób | Mechanizm | Ograniczenie |
|---|---|---|
| EXE | Bez klucza odszyfrowującego projekty i bez danych logowania do usług. Weryfikacja pakietów używa klucza publicznego. | Stałe protokołów, przykłady DEMO i jawne klucze weryfikujące dają się odczytać z pliku. Zabezpieczenia nie opierają się na utajnieniu algorytmu. |
| Chroniony projekt, pliki binarne, manifest, historia i kopie | Uwierzytelnione szyfrowanie bloków przed zapisem SQLite. Nowy nonce przy każdym uszczelnieniu. | Widać m.in. wersję, rozmiar i układ zmian. Powrót do starszej, poprawnej kopii nie zostanie wykryty bez oddzielnego rejestru wersji. |
| Indeksy chronionego projektu | HMAC-SHA-256 z odrębnym materiałem klucza. Transakcje SQLite w trybie DELETE, tymczasowe tabele w RAM. | Techniczny indeks może się powtarzać. Daty systemu plików i nazwy ścieżek są jawne. |
| Hasło i klucz w trakcie pracy | Oddzielne nieuruchamialne strony pamięci dla buforów pól i wyprowadzonego klucza. Blokada stron przed wpisaniem sekretu. Wyzerowanie przed zwolnieniem. | Dotyczy wyłącznie tych buforów. Klawiatura, IME, schowek, dane widoczne na ekranie, hibernacja, kopie w bibliotekach i w stanie systemu pozostają poza gwarancją. |
| Ustawienia i ostatnie projekty | Właściwe dla komputera. Profile chronione szyfrowane, pliki ustawień nie zawierają hasła. | Zewnętrzna ścieżka, czas i identyfikator projektu mogą zdradzać kontekst. |
| Raport, CSV, XLSX, obraz, surowy plik źródłowy, wydruk | Wyraźna decyzja operatora dla jawnego eksportu informacji poufnej. Ograniczony zestaw danych w wariancie inwestorskim. | Udostępniony plik oraz bufor wydruku działają niezależnie od blokady aplikacji. Przed przekazaniem obejrzyj treść, logo i nazwy. |

### Uzasadnienie parametrów

W formacie 2 [Argon2id 0.5.3](https://docs.rs/argon2/0.5.3/argon2/) otrzymuje 16-bajtową sól z generatora systemowego i zużywa 64 MiB przez trzy przebiegi w jednym torze. Daje 64 bajty, rozdzielone na dwa klucze po 32 bajty. Budżet pamięci ogranicza koszt dla laptopa. Jeden tor zachowuje zgodność z już utworzonymi plikami oraz umożliwia niezależne odtworzenie w testach z libsodium. Wartości przekraczają minimalny profil z [OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html). Profil z mniejszym zużyciem pamięci w [RFC 9106 §4](https://www.rfc-editor.org/rfc/rfc9106.html#section-4) ma cztery tory i inne parametry wyjścia. Przyjęty próg długości wynika z wytycznych [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html) dla pojedynczego czynnika. To punkt odniesienia przy doborze hasła, bez deklaracji certyfikacji.

[XChaCha20-Poly1305 0.10.1](https://docs.rs/chacha20poly1305/0.10.1/chacha20poly1305/) pozwala stosować [losowy 192-bitowy nonce](https://doc.libsodium.org/secret-key_cryptography/aead/chacha20-poly1305/xchacha20-poly1305_construction). Dane powiązane wiążą blok z indeksem i skrótem. [ring 0.17.14](https://docs.rs/ring/0.17.14/ring/hmac/index.html) sprawdza znacznik odblokowania. Utrata pliku nadal wymaga wymiany słabego hasła i oceny incydentu. Osoba mająca kopię może sprawdzać hipotezy o haśle bez udziału programu.

### Blokowanie

W `src/system/locked.rs` aplikacja rezerwuje osobne strony przez [VirtualAlloc](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualalloc) i wymaga powodzenia [VirtualLock](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtuallock). Windows gwarantuje wyłączenie z pliku stronicowania w czasie tej blokady. Przy braku przydziału operacja zwraca błąd. [Zeroize 1.9.2](https://docs.rs/zeroize/1.9.2/zeroize/) czyści zawartość przed [VirtualUnlock](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualunlock) i [VirtualFree](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualfree). Pamięć robocza Argon2 jest zerowana przy zwolnieniu i pozostaje stronicowalna.

W `src/desktop/password.rs` edytor przedstawia bibliotece GUI maskę pola. Program usuwa wykorzystane teksty zdarzeń i historię cofania pola oraz porzuca oczekujące hasła przy blokadzie. Przy przełączeniu projektu usuwa pola poprzedniej sesji. Po zakończeniu bieżącego zapisu blokada zdejmuje materiał klucza ze współdzielonych uchwytów. Odblokowanie wymaga ponownego wyprowadzenia klucza. Treść otwartego projektu pozostaje w procesie. Zamknij program i zablokuj system przed odejściem. Nie można zagwarantować niewidoczności sekretu podczas wykonywania programu osobie kontrolującej system lub sam proces. [Microsoft opisuje ograniczenia obsługi haseł w procesie](https://learn.microsoft.com/en-us/windows/desktop/SecBP/handling-passwords).

## Wejście, sieć i aktualizacje

- [Import](IMPORT_PL.md) rozpoznaje wybrane formaty jako dane. Stosuje ograniczenia rozmiaru, dekompresji i składni, odrzuca m.in. niedozwolone ścieżki i rozwijanie encji XML. Pojedynczy plik PDF dołączany jako dowód zachowuje swój oryginalny format. Traktuj eksportowany oryginał jako potencjalnie niezaufany dokument. Przejrzyj go w zatwierdzonym narzędziu organizacji.
- [Pomiary](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/docs/POMIAR_PL.md) zaczynają się od wybranego zbioru kart. Program nie loguje się do routerów, nie ustanawia VPN i nie uruchamia skanera. [HTTPS](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/docs/INTERNET_PL.md) domyślnie pozostaje wyłączony. Po zgodzie pojedynczy test celu używa TLS 1.2 lub 1.3, magazynu zaufania Windows i kontroli nazwy hosta przez [rustls 0.23.49](https://docs.rs/rustls/0.23.49/rustls/). [RFC 9325](https://www.rfc-editor.org/rfc/rfc9325.html) opisuje zalecenia dla TLS. Dostępność wybranego celu potwierdza tylko zaobserwowaną próbę.
- [Pakiety aktualizacji](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/docs/PAKIETY_PL.md) są danymi podpisanymi Ed25519. Weryfikuj odcisk klucza niezależnym kanałem. Utrzymuj klucz prywatny wydawcy poza aplikacją i paczką. Przywracaj wcześniejsze wydania danych dopiero po weryfikacji podstawy decyzji. Nie myl aktualizacji z importem projektu.

## Weryfikacja

`scripts/Test-Protection.ps1` sprawdza oba języki, blokadę po bezczynności, hasło, usuwanie wersji roboczej hasła i ponowne otwarcie. Dla P62 `validation/privacy.py` sprawdził 42 kombinacje wzorca i kodowania w pliku EXE, bez trafień. Oddzielny odczyt danych objął pięć plików. To test znanych wartości i konkretnych ścieżek zapisu. Nie jest pełnym dowodem odporności na analizę pamięci.

`validation/transport.py` i proces EXE wymieniły komunikaty TLS przez anonimowe potoki. Użyto klucza testowego jednorazowego serwera i syntetycznej nazwy w domenie .invalid, bez gniazd sieciowych. 22 przypadki objęły poprawną odpowiedź, błędną nazwę, nieznane źródło zaufania, wygasły certyfikat, przekierowanie i nieprawidłowe odpowiedzi. Wynik dotyczy kryptografii i parsera. Połączenie na konkretnej karcie pozostaje do sprawdzenia w izolacji. Pozostałe granice opisują [procedura odzyskiwania](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/docs/ODZYSKIWANIE_PL.md) i [warunki odbioru](../KNOWN_LIMITATIONS.md).
