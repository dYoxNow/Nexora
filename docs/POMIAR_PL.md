# Granice pomiaru lokalnego

## Wybór kart

Lista jest listą kandydatów. Wybór według GUID zostaje przepisany do zakresu po sprawdzeniu identyfikatora logicznego i aktualnego indeksu. Zmiana LUID, indeksu lub zejście łącza w czasie pomiaru przerywa pomiar tej karty. Późniejsze pojawienie się nowej karty nie rozszerza zakresu. Adres wildcard pozostaje bez przypisania. Współdzielony adres lokalny nie rozstrzyga przypisania. Dołączone eksporty mają własne domeny. Kolejne audyty są osobnymi migawkami. Zmiana zakresu nie usuwa zapisanych wcześniej raportów.

* [GetIfEntry2](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getifentry2) dostarcza liczniki każdego interfejsu. Różnice oktetów przeliczane są na bit/s według czasu monotonicznego. Przedziały ze zmianą prędkości, utratą łącza, cofnięciem licznika lub niepoprawnym czasem pozostają przerwami szeregu. Zmiany odrzuceń i błędów dotyczą karty. Dane nie mierzą strat na całym torze.
* Pomiary 60 s w profilach ogólnych, 120 s w OT. Ustawienie operatora od 1 do 3600 s. Skrócenie okna jest widoczne w wynikach. Krótka obserwacja nie wyznacza normy. Przepływy pomiędzy innymi portami mogą w ogóle nie być widoczne.
* Status wykrywania Nmap jest niezależny od pomiaru. Nie uruchamia się skanera. [PktMon](https://learn.microsoft.com/en-us/windows-server/networking/technologies/pktmon/pktmon) jest składnikiem systemowym. Do odczytu przygotowanych nagrań nie jest potrzebny PktMon.

## Krótkie okno metadanych

Zanim dojdzie do pomiaru, sprawdzane są wersje narzędzia i biblioteki systemowej, kompletność funkcji, pomoc dla konwersji PCAPNG i [stan rejestratora](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/pktmon-status). Obsługa strumienia jest ograniczona do API 1.0, bibliotek z rodziny 10.0 od kompilacji 26100 i aktywnego fizycznego Ethernet. Nie ma ścieżki zapisującej ETL. Nierozpoznana odpowiedź systemu, brak PktMon lub uprawnień, odmowa UAC, konflikt sesji bądź problem z mapowaniem pozostawiają dostępne liczniki. Wariant konsolowy `--local-audit` bezwarunkowo pomija rejestrację i opcjonalną kontrolę HTTPS.

* [Inicjalizacja Packet Monitor](https://learn.microsoft.com/en-us/windows/win32/pktmon/packetmonitor/nf-packetmonitor-packetmonitorinitialize) wymaga uprawnień administratora. GUI działa standardowo. Operator może oddzielnie dopuścić prośbę systemową dla jednej operacji. Po zgodzie w procesie pomocniczym działa wyłącznie funkcja odczytu. Kanał lokalny ogranicza listę do 32 identyfikatorów kart i czasu. Nie zawiera danych uwierzytelniających ani nazwy pliku projektu. Zamknięcie kanału kończy odbiór.
* [Wyliczenie źródeł](https://learn.microsoft.com/en-us/windows/win32/pktmon/packetmonitor/nf-packetmonitor-packetmonitorenumdatasources) odbywa się z ukrytymi identyfikatorami i bez nich. Wymagana jest jednoznaczna zgodność pola GUID typu NetworkInterface. Nazwa, zbliżony opis i MAC nie wystarczają. Nieobsługiwany rozmiar, przesunięcie, numer lub typ źródła uniemożliwia użycie próbki. Dla każdej karty wymagany jest pojedynczy punkt. Weryfikacja obejmuje stronę raportującą. Kopie z różnych kart nie są traktowane jak unikalne pakiety.
* Tworzona jest tylko [własna sesja](https://learn.microsoft.com/en-us/windows/win32/pktmon/packetmonitor/nf-packetmonitor-packetmonitorcreatelivesession). Jej źródła ogranicza [jawna lista komponentów](https://learn.microsoft.com/en-us/windows/win32/pktmon/packetmonitor/nf-packetmonitor-packetmonitoraddsingledatasourcetosession). Nie używa się globalnych poleceń start, stop, resetu liczników ani modyfikacji cudzych filtrów. Bezczynność weryfikowana jest przed utworzeniem i przed aktywacją. Narzędzie nie posiada wyłącznej blokady innych aplikacji. Należy potwierdzić zachowanie równoległych sesji API na konkretnym buildzie w laboratorium.
* [Strumień](https://learn.microsoft.com/en-us/windows/win32/pktmon/packetmonitor/nf-packetmonitor-packetmonitorcreaterealtimestream) ogranicza początek ramki do 96 bajtów w ulotnej pamięci systemowej. Początek krótkiej ramki może sięgać części danych wyższej warstwy. Analizator czyta oryginalny bufor wyłącznie podczas zdarzenia. W wyniku pozostawia statystyki i identyfikatory protokołów. Nie utrwala bufora, treści zapytań DNS, kluczy, pełnych sesji ani plików nagrań. Obowiązuje dodatkowy limit 64 MiB odczytanych prefiksów. Po przerwaniu z powodu rozbieżności lub limitu wyniki z tego strumienia są odrzucane. Wolumen strumienia dotyczy widocznych fragmentów. Przepływność pochodzi z liczników interfejsu.
* Mechanizmy bezpieczeństwa należy zweryfikować w odizolowanym środowisku testowym przed dopuszczeniem tej funkcji do pracy. Szczegóły blokad w raporcie testów. Wersja biblioteki sama w sobie nie jest potwierdzeniem obsługi. Zasoby są zwalniane w odwrotnej kolejności także po błędzie.

## Reguły O&M

Wzrost nieunicastu wymaga porównywalnych okien tej samej karty o co najmniej 100 pakietach i czasie 30 s. Liczniki Windows podają wspólną kategorię, a dane Ethernet z ramek rozróżniają oba rodzaje. Cykliczność jest weryfikowana oddzielnie dla kierunku i wzorca z datami obowiązywania. Widoczne przerwy wymagają odniesienia do błędów i dostępności punktu pomiarowego. Powtarzające się numery sekwencyjne są wskazówką do analizy. Próbka nie przesądza o przyczynach ani o jakości komunikacji w całym obiekcie. Dalsze kryteria i wartości progowe zawiera [kod reguł](https://github.com/dYoxNow/Nexora/blob/822e6960c7d632f8a4169bff1321f4b5f25317fe/src/audit/operations.rs) i [testy graniczne](https://github.com/dYoxNow/Nexora/blob/822e6960c7d632f8a4169bff1321f4b5f25317fe/tests/operations.rs).


### Ograniczenie danych innych kart

Przy otwarciu tablic Windows program ponownie wiąże zaznaczone GUID z parą LUID oraz ifIndex. Niepowtarzalności wymaga zarówno GUID, jak i para identyfikatorów systemowych. Zmiana numeru, nowy interfejs na miejscu odłączonego albo sprzeczność powodują pominięcie źródła i sygnalizację niepełnego zakresu.

Przynależność lokalnego gniazda wymaga jednoznacznego właściciela adresu wraz ze strefą IPv6. Powtórzenie pozycji na jednej karcie nie dodaje właściciela. Nasłuchy wildcard mają osobny widok. W przypadku niejednoznacznego adresu program zachowuje jedynie liczebność. Jeśli zdalny koniec odpowiada adresowi lokalnej karty poza zakresem, znikają zarówno adres, jak i zdalny port. Dotyczy też postaci IPv4 osadzonej w IPv6 i różnic zapisu strefy. W razie kolizji z takim adresem pomijane są także odnośne pola DNS i bram lub wpis sąsiada i trasy. W zakładce z tabelami oraz w części technicznej dokumentacji widać łączną liczbę pominiętych pól lub wpisów. Nie jest ona liczbą urządzeń.


## Jak czytać automatyczne wnioski OM.2

Na ekranie **Audyty → Wyniki → Wnioski O&M** wybierz wpis. Sprawdź najpierw punkt i czas UTC, następnie obserwację, znaczenie, ograniczenia i dalszą czynność. Przycisk **Migawka odniesienia** prowadzi do poprzedniego pomiaru, jeżeli był podstawą porównania i znajduje się w projekcie. **Utwórz zadanie** zachowuje powiązanie. Dla źródła zewnętrznego ustal zakres na podstawie metadanych. Numer interfejsu w pliku PCAPNG dotyczy konkretnej sekcji pliku. Zapis zegara w danych źródłowych może mieć mniejszą dokładność niż odstęp liczony przez parser.

| Stan | Jak go wykorzystać |
|---|---|
| Zaobserwowano | Opis dostępnej próbki. Pierwsze okno samodzielnie nie określa normy. |
| Sprawdź | Przekroczono próg przeglądu, powstała sprzeczność lub pojawiło się zdarzenie lokalne. Zbierz dowód uzupełniający. |
| Za mało danych | Wydłuż okno lub zweryfikuj jakość rejestracji, zegar i zakres źródła. |
| Poza zakresem | W punkcie brak wymaganej widoczności. Uzgodnij właściwe źródło z administratorem. |

Progi są przesłankami do przeglądu. Żaden z czterech stanów nie potwierdza awarii, zgodności ani poprawności aplikacji. Pole `n` oznacza liczbę odstępów dla cyklu, próbek dla ciągłości, pakietów danej próbki dla ruchu grupowego, LLDP i resetów, pakietów badanego kierunku dla odpowiedzi, powiązań dla IP–MAC.

| Reguła | Kryterium i ograniczenie |
|---|---|
| OM.CYCLE | Co najmniej 8 odstępów w kierunku, co najmniej 1 s i więcej pakietów niż odstępów. Spójne mediana, p95 i maksimum. Wzorzec zatwierdzony do odcięcia, ważny dla okna, zgodny z domeną, L2, VLAN, VRF, kierunkiem, protokołem i portem docelowym. Opcjonalny port źródłowy zawęża. Kilka wzorców pasujących do tego samego przepływu uniemożliwia wybór. Przegląd przy p95 ponad 1,5 okresu lub przerwie ponad 3 okresy. Pokrycie największej przerwy ze zdarzeniem karty kieruje w pierwszej kolejności do diagnostyki stanowiska. |
| OM.LINK | Chronologia odrzuceń, błędów oraz zmian stanu na własnej karcie. Początek okna jest zerem osi w milisekundach. Do sześciu zdarzeń w opisie. Szczegóły w licznikach. Przy braku zdarzeń potrzeba 30 s poprawnych różnic. |
| OM.GROUP | Co najmniej 30 s, 100 pakietów i brak przerwania. Długość dłuższego okna najwyżej 1,5 długości krótszego. Wzrost wymaga jednocześnie co najmniej 20 pakietów grupowych, co najmniej podwojenia tempa i wzrostu udziału o 10 punktów procentowych. Porównanie pomiarów Windows wymaga zgodności GUID, przedziału sieciowego, MAC, listy adresów, rodzaju i prędkości w obu kierunkach. |
| OM.RESET | Co najmniej 5 widocznych RST i udział w ogólnej liczbie ramek ponad dwukrotnie większy niż w poprzedniej porównywalnej próbce. Wymogi wielkości próbki jak dla OM.GROUP. |
| OM.REPLY | Brak widocznych ramek TCP kierunku przeciwnego przy co najmniej 8 w jednym kierunku. Do sygnalizacji zmiany potrzeba poprzednio co najmniej 8 w obu kierunkach i porównywalnych okien dla tej samej pary adresów i portów w tym samym punkcie. Widzialność ramek powrotnych sama nie dowodzi odpowiedzi aplikacji. |
| OM.BIND | Chronologia IP–MAC w jednej przestrzeni adresowej. Sprzeczne obserwacje w odstępie najwyżej sekundy wyróżnione osobno. Późniejsze pasujące zdarzenie DHCP między obserwacjami wskazuje możliwą nową dzierżawę. Inna VRF, L2, strefa IPv6 lub VLAN rozdziela serie. Pamięć podręczna Windows ma osobne zastrzeżenia dotyczące aktualności. |
| OM.LLDP | Liczba ramek i tagi widoczne w próbce. Dane stacji i portu tylko przy zgodności źródła, karty, domeny, czasu i identyfikatora okna. Brak widocznego tagu nie wyklucza VLAN. |

Wcześniejsza rejestracja Windows pozostaje w historycznej migawce. Porównanie nie przenosi jej ramek do danych bieżących. Dla pomiaru z pliku punkty odniesienia muszą mieć zgodne parametry źródła, w tym typ łącza, identyfikator interfejsu, zegar oraz zakres i parametry zapisu. Brak źródła, niespójny początek lub koniec, pominięte pakiety albo niepełna rejestracja ograniczają porównania. Zachowuj historię przy przenoszeniu projektu. Wybrany fragment lub eksport tabelaryczny może nie zawierać migawki potrzebnej do otwarcia odniesienia.


## Sieci za tunelem

[Wybór i pomiar kart VPN](VPN_PL.md) obejmuje także interfejs współdzielony. Przy aktywnej karcie fizycznej i tunelu oglądaj ich próbki osobno. Trasy z migawki nie tworzą połączeń fizycznych na mapie. Zmiana przypisania karty w trakcie audytu kończy jej ciągłą obserwację.

