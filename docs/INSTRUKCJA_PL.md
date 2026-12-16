# Nexora Portable · instrukcja operatora

**Windows x64 · 1.0.0-rc.1**

Kandydat do odbioru. Przed zastosowaniem sprawdź [ograniczenia](../KNOWN_LIMITATIONS.md) i [wyniki testów](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/TEST_REPORT.md). Wersja ta nie ma dopuszczenia produkcyjnego. Pierwsze ćwiczenie wykonaj w przykładzie DEMO.

## Jak rozpocząć

1. Rozpakuj cały ZIP do osobnego katalogu lokalnego. Porównaj SHA-256 pliku `Nexora.exe` z wartością otrzymaną przy przekazaniu. W PowerShell w katalogu programu możesz użyć `Get-FileHash -Algorithm SHA256 -LiteralPath .\Nexora.exe`. Aplikacja nie wymaga instalatora, Office, Nmap ani konta. Uruchom ją jako zwykły użytkownik. Plik nie jest podpisany. Przy niezgodności skrótu lub blokadzie przez politykę organizacji przerwij uruchamianie i sprawdź pochodzenie pliku.
2. Na ekranie **Projekty** wybierz **Otwórz przykład**. Utworzysz oddzielną kopię materiału szkoleniowego PV 5 MW. Sprawdź oznaczenie **DEMO**. Zobacz 82 aktywa i trzy migawki. W tym projekcie audyt korzysta z danych szkoleniowych. Drugi przykład znajduje się w `DEMO/DEMO-PV-05.nexora` w paczce. Otwórz jego kopię, jeśli chcesz edytować plik i nadal zachować pierwotny skrót dostawy. Ten wariant zawiera komplet 18 rodzajów dokumentów.
3. Na **Pulpicie** sprawdź karty zakresu i wyniki. Wybierz **Mapa → Tabela**. Wróć do grafu i obejrzyj te same urządzenia w widokach fizycznym i L3. W **Inwentaryzacji** użyj filtra **Bez IP**. W **Audytach** przejdź do **Wyników** i otwórz ustalenie. Sprawdź źródło, datę, wskazane urządzenie i potrzebny dowód.
4. W **Raportach** wybierz **Kartę wyjść WAN**. Rozwiń sekcje, przejdź do przesłanki i wróć. W **Podglądzie wydruku** sprawdź układ. Przez **Eksportuj raport → PDF** zapisz oryginał. Po ponownym uruchomieniu odszukaj ten sam numer i rewizję.
5. Przy pierwszej pracy z dokumentacją obiektu użyj osobnego **Nowego projektu**. Wprowadź nazwę, obiekt i autora. Dla dokumentacji poufnej wybierz **Szyfruj projekt i kopie odzyskiwania** przed zapisaniem. Wprowadź unikalne hasło liczące co najmniej 15 znaków i przechowuj je poza projektem. Nie ma klucza awaryjnego.

## Zakres i przebieg audytu

Na górnym pasku przełączaj projekt. W **Ustawieniach** możesz wybrać język, jasny, ciemny lub systemowy wygląd, skalę i ograniczenie ruchu. Dolny pasek informuje o zapisie. Przed dodaniem poufnych danych sprawdź docelowy katalog i położenie kopii.

1. Na **Pulpicie** wybierz **Interfejsy Windows** obok przycisku audytu. Nowy projekt proponuje aktywny Ethernet. Sprawdź opisy, stan, prędkość, prefiksy, bramy i źródła. Wyczyść wybór lub zaznacz potrzebne karty. Filtr listy nie usuwa ukrytych zaznaczeń. Sprawdź licznik i użyj **Zastosuj wybór**. Bez wyboru uruchomienie jest zablokowane.
2. W przypadku już zestawionych L2TP/IPsec, SSTP, OpenVPN, FortiClient SSL VPN i IPsec użyj **Aktywne VPN**, potwierdź kartę i **Typ VPN**. Przy wspólnym interfejsie zaznacz **Wspólna karta**. Dla odseparowanego pomiaru pozostaw numer 0. Tylko dla potwierdzonego, tego samego obiektu na własnej karcie używaj ponownie ustalonego numeru 1–9999. [Procedura VPN i interpretacja tras](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/docs/VPN_PL.md).
3. Wybierz profil i zatwierdź. Przy pierwszej próbie pozostaw **Integracje → Internet** wyłączone. Audyt działa bez potwierdzania dostępu do Internetu. Przed startem odczytaj długość okna i zakres. W zwykłym audycie podstawą są tablice i liczniki. Typowe okno wynosi 60 s, w OT 120 s. [Pomiary i warunki dodatkowej obserwacji](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/docs/POMIAR_PL.md).
4. Wybierz **Rozpocznij audyt**. W czasie pracy sprawdzaj etap, liczniki i dostępne źródła. Możesz pracować w tle i wrócić przez **Postęp**. **Zakończ pomiar** skraca okno. **Anuluj** przerywa kolejne czynności. Po przerwaniu sprawdź etap, częściowość i kompletność dokumentów. Wznowienie bieżącego odczytu tworzy nowe okno. Uzupełnianie brakujących dokumentów zachowuje stan odciętej migawki.
5. Po zakończeniu wybierz **Zobacz wyniki**, **Uzupełnij braki** lub **Otwórz raport**. Porównaj czasy i statusy dla każdej karty. Utrata karty ogranicza wnioski. Program nie dodaje w jej miejsce innej karty. Materiały dostarczone po odcięciu uwzględnij w nowej migawce.

| Profil | Zastosowanie |
|---|---|
| Szybki | Pierwsze rozpoznanie zakresu, rejestru, usług, mapy i podsumowania |
| Pełny | Analiza konfiguracji, polityk, ryzyk, wymagań i historii |
| Odbiorowy | Sprawdzenia, dokumentacja powykonawcza, braki, protokół i odbiór |
| OT | Zależności produkcyjne, dostępność, odpowiedzialność i skutki dla ludzi |
| Własny | Wybór potrzebnych dokumentów i parametrów bieżącego przebiegu |

## Co potwierdzają dane

**Stan sieci** pokazuje liczniki i jakość próbki. Wybierz kartę, wskaźnik i okres. **Dane tabelaryczne** dają wartości do weryfikacji i eksportu. W **Trasach VPN** można sprawdzić znany adres względem zapisanych prefiksów. Wyszukanie nie wysyła pakietów. Brak ruchu widocznego dla tej karty może wynikać z topologii, krótkiego okna lub braku drugiego kierunku. Wpis sąsiada może być nieaktualny. Lokalny nasłuch, gniazdo UDP i rekord usługi z importu mają różne znaczenie.

**Internet**, **Ochrona routera** i **Pokrycie dowodami** pokazują odrębne wyniki. Rozróżnij kartę, rodzinę IP, strefę, laptop, router i urządzenie OT. Sama trasa domyślna nie potwierdza dostępu. [Opcjonalny profil Cloudflare](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/docs/INTERNET_PL.md) wymaga osobnego zatwierdzenia. Nazwa `one.one.one.one` służy do sprawdzania tożsamości serwera. Adres IPv4 `1.1.1.1` wskazuje miejsce połączenia. Nie wykonuj prób online w sieci, w której dopuszczono wyłącznie pasywną obserwację.

## Źródła i dowody

- **Źródła → Importuj** służy do odczytu przygotowanych danych. Wybierz typ, pliki, projekt oraz domenę. Przy tabelach sprawdź arkusz, kodowanie, separator i profil kolumn. Przy PCAPNG sprawdź sekcję, interfejs i przypisanie. Przejrzyj rozpoznane wartości i pominięcia przed scaleniem. [Przewodnik formatów](IMPORT_PL.md) opisuje również ograniczenia składni sześciu rodzin konfiguracji.
- Wskaźnik Nmap rozdziela obecność pliku programu, gotowość importu XML i dane ostatniego raportu. Importuj pojedynczy XML, grupę plików lub wskaż folder XML. Przejrzyj **Historię źródeł** i **Kwarantannę**. Sprawdź częściowe wyniki po zakończeniu zapisu przez autora. Brak wiersza w XML nie określa stanu portu. Program nie uruchamia skanera.
- **Dodaj dowód** pozwala przypisać zdjęcie lub wcześniejszy dokument z opisem i ograniczeniem dostępu. Zachowuj tylko potrzebne materiały. Ukryj sekrety przed importem. Oryginał załącznika może zawierać metadane. Podgląd zastrzeżonego załącznika wymaga ponownego potwierdzenia hasła. Jawna kopia jest niezależnym plikiem.
- **Integracje → Pakiety offline** służą aktualizowaniu słowników, reguł i materiałów. Ustal odcisk klucza wydawcy niezależnym kanałem, sprawdź wersję i zakres podglądu. W razie pomyłki przywróć poprzednią wersję. [Procedura aktualizacji](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/docs/PAKIETY_PL.md).

## Mapa i rejestr

Wybierz migawkę i warstwę mapy. Widoki fizyczny, L2, L3, VLAN, strefy, WAN/VPN, komunikacja, RS485/232 i projekt odpowiadają na różne pytania. Wykorzystaj legendę, minimapę, filtry, wyszukiwanie i tabelę. Przy dużej sieci zacznij od grup, następnie otwórz relacje wewnętrzne. Przesuwaj płótno środkowym przyciskiem, zmieniaj przybliżenie i przypinaj pozycje w trybie ręcznym. Eksportuj do SVG, PNG, PDF, GraphML lub XML draw.io zgodnie z potrzebami odbiorcy.

Przy relacji sprawdź źródło, porty, czas i siłę dowodu. Wzajemne LLDP dokumentuje sąsiedztwo. Wpisy FDB wskazują osiągalność, a LAG i STP wnoszą informację o agregacji i przekazywaniu. Potwierdzenie kabla wymaga dowodu terenowego. Przy nieznanym segmencie sprawdź oznaczenia obu końców i zapisz datę, wynik oraz zdjęcie. Nie przypisuj urządzeniu za routerem adresu MAC bramy.

W **Inwentaryzacji** wybierz rejestr, ustaw **Filtry**, **Kolumny** i zapisz **Widok**. Dodaj aktywo z nazwą, rolą i domeną. Urządzenie bez IP nadal może mieć UUID, ważną funkcję i właściciela. Uzupełnij dane projektowane i pola własne. Odróżniaj zatwierdzenie wpisu od obserwacji. Przy edycji seryjnej użyj **Sprawdź zakres** przed zastosowaniem. Po zapisie skontroluj autora i rewizję w historii.

## Decyzje i dokumenty

W **Audytach** filtruj wyniki według grupy i stanu. PASS oznacza spełnienie konkretnego testu przy wskazanych dowodach. FAIL wymaga działania, PARTIAL uzupełnienia, UNKNOWN ustalenia podstaw, MANUAL_REVIEW oceny osoby, a NOT_APPLICABLE uzasadnienia wyłączenia. Odczytaj mianowniki i brakujące dane. Dla ryzyk sprawdź kryteria macierzy 5 × 5 i odpowiedzialność. Przy sprawdzeniu zapisz dowód, wynik, termin i działanie. Śledź zadanie w Kanban i kalendarzu. Ponów weryfikację po naprawie. W **Zmianach** wybierz porównywalne migawki.

W rejestrach podmiotów, usług, systemów, obiektów i zasobów publicznych ustal właściciela, podstawę i powiązania UUID. Wykaz publiczny wymaga sprawdzenia zakresów i decyzji administratora. [Dokumentacja KSC](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/docs/KSC_PL.md) wyjaśnia stosowalność. Wynik programu nie jest certyfikatem. Eksport nie wysyła informacji do organu.

W **Raportach** wyszukaj wydanie według obiektu, daty, typu, autora, rewizji i stanu. Przed **Utwórz raport** sprawdź dane organizacji, klasyfikację i logo. Wybierz typ, sekcje, orientację A4 i arkusze mapy A3. Porównaj podgląd z rejestrem i dowodami. Otwórz **Szczegóły wydania** i zatwierdź po sprawdzeniu. Kolejne zmiany dokumentuj nową rewizją. Oryginalny PDF zapisuj przez eksport. Drukarka może dopisać do wydruku nazwę użytkownika. Przy przekazaniu inwestorowi użyj ograniczonego wariantu i zweryfikuj wszystkie pola.

| Cel | Format |
|---|---|
| Odtworzenie całego projektu | `.nexora` z oryginalnymi dokumentami i zależnościami |
| Wybrane pozycje, audyt lub podzbiór | `.nexora-part` z manifestem, zależnościami i podglądem konfliktów |
| Edycja tabel | XLSX lub CSV ze schematem, UUID i rewizją. Profil Excel PL to UTF-8 z BOM i średnikiem. Uniwersalny używa przecinka. Kolumny identyfikatorów importuj jako tekst. |
| Przekazanie dokumentu | PDF, HTML offline, XLSX, JSON lub CSV. Wcześniejszy PDF można załączyć jako dowód. |
| Aktualizacja danych aplikacji | `.nexora-pack` podpisany przez zaufanego wydawcę |

Przed eksportem sprawdź liczbę rekordów, dowody, zależności, jawność i ścieżkę. W imporcie wybierz nowy projekt lub scalanie. Obejrzyj pozycje nowe, zgodne, sporne i odrzucone. Zachowaj lokalną wersję, przyjmij przychodzącą lub zachowaj osobną rewizję odpowiednio do rodzaju konfliktu. Po zapisaniu użyj **Otwórz dane** i porównaj UUID, powiązania oraz wersje raportów. Po przeniesieniu na inny komputer potwierdź ścieżki, zakres kart i uprawnienia od nowa.

## Skróty i sytuacje awaryjne

| Klawisze | Działanie zależne od widoku |
|---|---|
| Ctrl+N, Ctrl+O | Tworzenie i otwieranie projektu |
| Ctrl+S, Ctrl+Z | Zapis oraz cofnięcie w bieżącym kontekście |
| Ctrl+F | Wyszukiwanie w projekcie, tabeli, mapie, audycie lub raporcie |
| Tab, Shift+Tab, Enter, Esc | Kolejne pole, poprzednie pole, zatwierdzenie, powrót lub zamknięcie dialogu |
| Ctrl++, Ctrl+−, Ctrl+0 | Zwiększenie, zmniejszenie i przywrócenie skali |
| Ctrl+P, Home, End | Druk i przejście do pierwszej lub ostatniej strony w podglądzie |

Domyślny autozapis korzysta z bieżącego systemowego folderu Pobrane i podfolderu `Dokumentacja_OT`. W **Ustawieniach** możesz zmienić folder, interwał i liczbę kopii. Przy odmowie zapisu zachowaj otwarte okno. Sprawdź ścieżkę kopii awaryjnej, zwolnij blokadę albo wybierz inny katalog i ponów. Przy awarii zachowaj projekt wraz z plikiem `-journal`. Zobacz [procedurę odzyskiwania](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/docs/ODZYSKIWANIE_PL.md) i [zasady ochrony](BEZPIECZENSTWO_PL.md).

W **Ustawieniach** znajdziesz także pomoc, wersję, licencje i eksport tekstów licencyjnych. Przy zgłoszeniu problemu podaj wersję, numer kompilacji Windows, krok i zanonimizowany błąd. Nie dołączaj pliku obiektu, źródeł ani haseł.
