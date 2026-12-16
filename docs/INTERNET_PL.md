# Dostęp do Internetu i kontrola HTTPS

Program rozpoczyna pracę offline. Import plików, rejestr, mapa i raporty działają bez sieci. Jedyną opcjonalną operacją sieciową audytu jest kontrola jednego celu HTTPS. Wymaga decyzji operatora i jest wyłączona w trybie pasywnym.

## Odczyt wyniku

Na pulpicie wybierz **Internet**, a następnie konkretną kartę, strefę i rodzinę adresów. Rozdziel wynik laptopa, routera i urządzenia OT. Sprawdź osobno dowód techniczny, dozwolony zakres oraz wymagania organizacji. Trasa domyślna, sygnał łączności Windows czy obecność sesji mogą wspierać analizę. Żadna z tych informacji nie potwierdza pełnego dostępu od wszystkich urządzeń do wszystkich usług.

Wynik `TARGET_ONLY` oznacza spełnienie warunków celu HTTPS z jednego laptopa, wybranej karty i rodziny IP w podanym oknie. Awaria, nieoczekiwany kod, inna treść, wygaśnięcie czasu lub przekierowanie pozostawiają dostęp niepotwierdzony. Nie traktuj ich jako dowodu izolacji. Sprawdź m.in. wymaganie logowania na portalu, proxy organizacji, przejście przez centralę, reguły wyjścia i dostępność celu. Aplikacja nie pobiera odsyłaczy i nie loguje się na portalu.

## Opcjonalny punkt odniesienia

Domyślna propozycja to **Cloudflare**. `one.one.one.one` jest [nazwą hosta podawaną przez Cloudflare](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-tls/). [Adresy usługi](https://developers.cloudflare.com/1.1.1.1/ip-addresses/) to osobne wartości. Zaznacz jeden adres i jedną kartę, zgodnie ze zgodą organizacji.

| Element | Wartość profilu |
|---|---|
| Nazwa w SNI, certyfikacie i HTTP | `one.one.one.one` |
| Wariant IPv4 | `1.1.1.1` |
| Wariant IPv6 | `2606:4700:4700::1111` |
| Transport | HTTPS na porcie 443, TLS 1.2 lub 1.3, HTTP/1.1 |
| Jeden zasób | `GET /cdn-cgi/trace` |
| Warunek | Status 200 i zwykły tekst zawierający zgodną nazwę hosta, schemat HTTPS, rozpoznaną wersję TLS i trzyliterowe oznaczenie węzła |
| DNS | Statyczne przypisanie nazwy do jednego IP, bez rozwiązywania nazwy celu przez sieć |
| Rozmiar | Do 8 KiB treści odpowiedzi |
| Zapisywane | Wynik, nazwa celu, czas, kontekst wybranej karty i rodziny IP. Bez treści odpowiedzi. |

Cloudflare [opisuje zasób diagnostyczny](https://developers.cloudflare.com/fundamentals/reference/cdn-cgi-endpoint/) jako sposób identyfikacji obsługującego węzła. Nie ma gwarancji stałego formatu odpowiedzi ani dostępności zasobu przez każdy adres. W razie zmiany formatu lub przekierowania weryfikacja pozostanie nierozstrzygnięta. Serwer odbiera dane warstwy połączenia, w tym adres źródłowy po ewentualnym NAT. Aplikacja nie wysyła wykazu urządzeń, danych projektu, telemetrii ani żądań DNS do usługi 1.1.1.1. Adres ewentualnie zwrócony przez serwer nie jest kopiowany do rejestru publicznych zasobów podmiotu.

1. Wybierz na pulpicie używaną kartę Windows. Zatwierdź zakres.
2. W integracjach otwórz punkt HTTPS. Użyj profilu Cloudflare IPv4 albo IPv6 lub wpisz nazwę i jeden adres zatwierdzonego zewnętrznego serwera. Dla innego hosta używany jest zasób `/`. Przy kodzie 204 wymagana jest pusta odpowiedź. Dla pozostałych kodów 2xx wpisz przekazany przez administratora skrót SHA-256 stabilnej treści odpowiedzi. Sam kod 200 mógłby pochodzić ze strony logowania.
3. Zaznacz kartę z zakresu projektu i potwierdź decyzję organizacji tylko wtedy, gdy rzeczywiście ją uzyskano. Zapisanie ustawień nie uruchamia połączenia. Zmiana parametrów unieważnia poprzednią zgodę.
4. Próba w zwykłym audycie wymaga przypięcia lokalnego adresu, weryfikacji trasy przed i po żądaniu, sprawdzenia opcji wyjściowego interfejsu i certyfikatu TLS z zaufanymi korzeniami systemowymi. Nie ma przełączenia na inny adres, inną rodzinę lub inną kartę. Brak pewności przerywa próbę. Ograniczenia zewnętrzne, takie jak NAT, tunel lub inspekcja TLS organizacji, mogą wymagać niezależnego dowodu od IT.
5. Wyłącz kontrolę w integracjach, jeżeli zgoda nie obowiązuje. Nie używaj profilu wskazującego cudzy serwer bez akceptacji organizacji.

## Zakres decyzji

Dwie aktualne polityki tego samego stanowiska dla jednej karty oraz rodziny adresów nie wystarczają do przypisania odpowiedzi do każdej strefy. W takim przypadku aplikacja zachowuje jedną obserwację karty bez strefy. Niejednoznaczna tożsamość lub wiele prób dotyczących tej samej karty i rodziny nie daje pozytywnego wyniku. Polityka utworzona po oknie nie wpływa na wcześniejszy pomiar. Wynik dla „laptop” nie potwierdza dostępu z routera, PLC ani innych urządzeń.

## Karta VPN

Dla [tunelu](VPN_PL.md) odcisk celu obejmuje także tożsamość i adresy karty oraz wybór operatora. Zgoda dotyczy jednego audytu. Po restarcie i po wykorzystaniu zgody trzeba ją odnowić. Karta oznaczona jako współdzielona nie jest dozwolona jako punkt próby. Wykonanie wymaga zgodności rodziny, konkretnego adresu, trasy i powiązania gniazda. Jest to jedyna opcjonalna funkcja sieciowa audytu.

