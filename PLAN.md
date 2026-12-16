# NEXORA • plan realizacji

Specyfikacja znajduje się w [docs/SPEC_PL.md](docs/SPEC_PL.md). Dokument roboczy uwzględnia późniejsze decyzje użytkownika. Pierwotny załącznik w Pobranych ma SHA-256 `58DBCE2D95E55DE960DC57086401E41CF62E3941C7965DA31B306FD94FFE10B3`. W przypadku rozbieżności pierwszeństwo mają sekcje 15–19 oraz zasady doboru interfejsów z §11.

| Etap | Zakres | Warunek przejścia |
|---|---|---|
| A | Środowisko, wersje, granice prywatności, źródła | Lokalny kompilator MSVC, wykonanie x64 |
| B | Odczyt Windows, zakres GUID, Nmap XML, projekcja i raport | Przebieg w EXE, bez operacji aktywnych |
| C | Rejestry, trwałość, wersje, szyfrowanie, wymiana | Zapis, odczyt, rozstrzyganie konfliktu, odtwarzanie |
| D | Graf dowodów, telemetria, konfiguracje, reguły | Testy pozytywne i negatywne, brak błędnie przypisanych połączeń |
| E | Pulpit, mapa, inwentaryzacja, audyty, raporty i ustawienia PL/EN | Przejścia od projektu do raportu i z powrotem |
| F | Profile, demonstracja, raporty i pakiety | Niezależne odczyty, porównanie źródeł i plików |
| G | Interfejs na EXE, stabilność, pomiary, prywatny audyt | Powtarzalne dane, dowody wizualne i per artefakt |
| H | Kontrola licencji i dystrybucja | Niezmienny SHA-256, macierz bez luk dla wydania 1.0 |

Po każdej zmianie weryfikować scenariusz źródłowy i jego regresje. Dowody rozdzielać na rzeczywiste lokalne i syntetyczne. Budowa techniczna nie jest dopuszczeniem wydania.
