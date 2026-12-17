# Nexora 2.0 · instrukcja przeglądu offline

## 1. Otwórz projekt i sprawdź urządzenia

Rozpakuj paczkę na lokalnym dysku Windows x64 i uruchom **Nexora.exe**. Do pracy z plikami wystarczą zwykłe uprawnienia użytkownika. Widok **Skan** służy do wczytywania zapisanych danych. Program nie wysyła zapytań do urządzeń.

**Na próbę** wybierz **Otwórz DEMO**. Dwa przeglądy przykładowego obiektu mają po 28 urządzeń. W widoku **Przeglądy** znajdziesz jedno nowe urządzenie, jedno zniknięcie i trzy zmienione hosty. Dane przykładowe pozostają w pamięci. Raporty z nich są oznaczone jako DEMO.

**Dla własnego obiektu** na ekranie startowym wpisz nazwę i wybierz **Utwórz projekt**. Zapisz nowy plik `.nexora` na lokalnym dysku. Możesz też wybrać **Otwórz** i wrócić do wcześniejszego projektu. Projekt tylko do odczytu pozwala przeglądać historię. Aby dopisać dane, wybierz **Zapisz kopię** i nową nazwę.

### Wczytanie danych

1. W widoku **Skan** wybierz sekcję dla tabel bez oznaczeń. Naciśnij **F5** i wskaż plik CSV, XLSX, PCAP lub PCAPNG o rozmiarze do 128 MiB. **Esc** zatrzymuje import.
2. Każdy poprawnie wczytany plik tworzy osobny przegląd. Dane z tej samej chwili możesz zebrać w jednym skoroszycie. Nazwij arkusze zgodnie z ich zawartością. Obsługiwane sekcje to `arp`, `dhcp`, `lldp`, `cdp`, `fdb`, `if_mib` i `bridge`.
3. Pierwszy wiersz tabeli zawiera nazwy kolumn. W CSV możesz wskazać sekcję w każdym wierszu. Poniżej znajduje się przykład w UTF-8.

```csv
section;ip;mac;name;prefix;gateway
arp;192.0.2.10;02:00:00:00:00:10;Panel;192.0.2.0/24;192.0.2.1
dhcp;192.0.2.11;02:00:00:00:00:11;Biuro;192.0.2.0/24;192.0.2.1
```

W sekcjach `arp` i `dhcp` podaj co najmniej IP lub MAC. Dla usługi podaj razem `port`, `proto` (`tcp` lub `udp`) i `state` (`open`, `closed`, `filtered`, dla UDP także `open_or_filtered`). W kolumnie `at` można podać czas UTC w milisekundach od początku 1970 r. Pomiń hasła i inne poufne dane.

### Hosty i mapa

W widoku **Hosty** wyszukaj urządzenie i kliknij wiersz, aby sprawdzić jego historię, usługi oraz pochodzenie danych. Przypisanie producenta na podstawie MAC jest wskazówką. Przy zmianie adresu sprawdź, czy zgadzają się też inne cechy urządzenia.

**Mapa → L3** grupuje urządzenia według podsieci. **L2** pokazuje sąsiedztwo, gdy dostępne są dane o połączeniach. Sam wpis w tablicy FDB wskazuje, przez który port widać adres. Po drodze może być kolejny przełącznik. Przy braku danych L2 aplikacja wyjaśnia ograniczenie. Można wybrać układ warstwowy lub ręczny.

<div style="break-before: page"></div>

## 2. Porównaj stan obiektu i zapisz raport

W widoku **Przeglądy** wybierz datę w czasie UTC, następnie **Porównaj z tym** przy wcześniejszym przeglądzie. Ustawienie kursora na nazwie pliku pokazuje jego skrót SHA-256. Sprawdź, czy oba pliki dotyczą tego samego obiektu i podobnego zakresu.

| Wynik | Jak go odczytać |
|---|---|
| Nowy | Brak jednoznacznego dopasowania we wcześniejszych danych. Sprawdź możliwe dopasowania. |
| Zmieniony | Sprawdź różnice adresów, nazw, usług, modelu, firmware i klasy. |
| Nie sprawdzono | Brakuje danych o obecnym stanie urządzenia. Sam import nie potwierdza pełnego pokrycia adresów. |
| Zniknął | Taki wniosek wymaga kompletnego przeglądu obejmującego poprzedni adres. Możesz to zobaczyć w DEMO. |

### Wzorzec obiektu

1. Wybierz właściwy przegląd i **Zapisz jako wzorzec**. Pozostaw zaznaczone urządzenia, których oczekujesz, i kliknij **Zapisz wybór**.
2. Wybierz **Przegląd według wzorca**. W projekcie wskaż kolejny plik. W DEMO program wykorzysta drugi zestaw przykładowy.
3. Sprawdź wskazane odstępstwa. Jeśli zmiana jest uzgodniona, wpisz uzasadnienie i wybierz **Akceptuj odchylenie**. Powstanie kolejna wersja wzorca. Poprzednie wersje pozostają w historii.

### Raport dla odbiorcy

Wpisz wykonawcę. Wybierz **Raport PDF** dla bieżącego przeglądu albo **Raport zmian PDF** po wybraniu dwóch dat. Przy obu przyciskach znajdziesz również CSV i JSON. CSV używa średnika i UTF-8 ze znacznikiem BOM. Aby wyeksportować tylko widoczne hosty, ustaw filtry w widoku **Hosty** i naciśnij **Ctrl+E**.

### Projekty i kopie

- Starszy, zamknięty plik 1.x otwórz przez **Otwórz** i wybierz **Importuj do nowego projektu**. Wskaż nową nazwę. Aplikacja odczyta dostępne dane hostów i zachowa oryginał. Zaszyfrowane pliki obsłuż w wersji archiwalnej.
- Jeżeli zapis się nie powiedzie, pozostaw aplikację otwartą i wybierz **Zapisz kopię** na innym lokalnym dysku. Zadbaj o zapas miejsca i ogranicz dostęp do projektu oraz raportów.
- W **Ustawieniach** możesz zmienić wygląd i zapisać wykaz składników z licencjami.

**Skróty** · Ctrl+1–4 przełącza widoki, Ctrl+F otwiera wyszukiwanie, Ctrl+E eksportuje hosty. F5 przy otwartym projekcie wybiera plik, a bez projektu otwiera DEMO. Esc anuluje import.
