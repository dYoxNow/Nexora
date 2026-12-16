# Obserwacja sieci dostępnych przez VPN

## Praca na obiekcie

1. Użyj firmowego klienta i zatwierdzonego połączenia. Nexora odczytuje interfejsy widoczne w Windows. Nie zakłada tuneli, nie zmienia tras, nie potrzebuje haseł ani plików profilu klienta.
2. Na pulpicie otwórz **Interfejsy Windows** i odśwież wykaz. **Aktywne VPN** zastępuje roboczy wybór aktywnymi kandydatami z prawidłowym adresem unicast. Przy pustym wyniku poprzedni wybór zostaje. **Tylko VPN** filtruje widok. Przed zatwierdzeniem sprawdź liczbę wybranych kart, także ukrytych.
3. Dla każdej wybranej karty sprawdź pole **Typ VPN**. Przy zwykłej karcie rozwiń jej szczegóły. Wybierz protokół znany z dokumentacji połączenia. W razie wątpliwości pozostaw **Bez deklaracji**. Aplikacja odróżnia wskazówkę sterownika od deklaracji operatora.
4. Jeżeli tunel nie ma własnej karty, wskaż interfejs przenoszący także ruch lokalny i zaznacz **Wspólna karta**. Dla fizycznej karty oznaczonej jako VPN ta opcja jest obowiązkowa. Wnioski dotyczą wtedy całej karty. Brak przypisania bajtów i sesji do konkretnego tunelu. Kontrola HTTPS z takiej karty jest wyłączona.
5. Przy osobnej karcie zostaw numer **0**, aby utworzyć odrębny zakres pomiaru. Jeśli kolejne pomiary mają dotyczyć tego samego obiektu, przed każdym z nich podaj ten sam numer z zakresu 1–9999, unikalny dla sieci w projekcie. Numer obowiązuje przez jeden audyt. Użyj innego numeru po przełączeniu na inny obiekt, nawet jeżeli karta i adresacja pozostały takie same.
6. Kliknij **Zastosuj wybór** i rozpocznij audyt. W **Audyty → Stan sieci → Trasy VPN** wybierz migawkę i zakres. Wpisz znany adres IPv4 albo IPv6 obiektu bez maski, portu i strefy. Porównanie korzysta tylko z tablic zapisanych w migawce. Adres z pola nie trafia do projektu. Funkcja nie pyta DNS i nie wysyła pakietów do obiektu.
7. **Trasy karty** otwierają tablicę z filtrem i eksportem CSV. **Wykres karty** pokazuje liczniki. **Rejestr tuneli** otwiera dokumentację ręczną. Ustal oddzielnie, jakie VLAN, VRF, polityki i ograniczenia dostępu dotyczą obiektu.

## Interpretacja wskazań

| Połączenie | Jak wybrać punkt obserwacji |
| --- | --- |
| L2TP/IPsec, SSTP, IKEv2/IPsec | Sprawdź kartę klienta Windows, jej stan i adresy. Oznaczenie PPP jest zbyt ogólne do określenia protokołu. |
| OpenVPN | Sprawdź adapter TAP-Windows, Wintun albo DCO używany przez aktywne połączenie. Inny program też może korzystać z tego samego sterownika. |
| FortiClient SSL VPN, FortiClient IPsec | Wybierz właściwy interfejs i tryb według klienta. Sama nazwa producenta nie rozróżnia obu sposobów zestawienia tunelu. |
| IPsec bez osobnego interfejsu | Oznacz kartę współdzieloną. Polityka szyfrowania może obejmować jedynie część ruchu. |
| WireGuard, inny VPN | Oznacz dedykowaną kartę albo wskaż interfejs współdzielony. Wskazówka tunelu pozostaje informacją pomocniczą. |

Położenie urządzeń za VPN pozostaje nieznane bez dowodów z obiektu. Nie sumuj licznika logicznego i nośnika fizycznego. Ten sam ruch może przejść przez obie warstwy. Brak wpisów ARP, NDP lub LLDP na połączeniu routowanym nie stanowi dowodu awarii. PktMon w tym projekcie nie przypisuje ramek do tuneli. Można wykorzystać wcześniej przekazane, dopuszczone do przetwarzania metadane PCAP lub PCAPNG i administracyjne wykazy tras.

Dla każdej rodziny IP aplikacja osobno oznacza trasę domyślną `/0`, dwie uzupełniające się trasy `/1` i wpisy szczegółowe. Para `2000::/4` i `3000::/4` obejmuje `2000::/3`, a nie całą przestrzeń IPv6. W zestawieniu pominiętych wpisów mogą znajdować się adresy lokalnego łącza, własne adresy karty i trasy rozsyłania grupowego. Trasy stanowią opis konfiguracji w chwili odczytu. Nie przesądzają o stanie zdalnej usługi ani o dostępie do Internetu.

W każdym przedziale sieciowym Windows osobno liczy się najdłuższy pasujący prefiks, a następnie najmniejsza suma metryki interfejsu dla danej rodziny i metryki trasy. Wyniki równorzędne pozostają widoczne. Inne karty, których użytkownik nie wybrał, reguły klienta, zapora i zmiany w czasie mogą zmienić faktyczny wybór trasy. Przykładowo wpis `10.40.1.0/24` dla `10.40.1.64` wygrywa z `10.40.0.0/16` przy dowolnej niższej metryce tego drugiego wpisu.

## Rozdzielenie obiektów

Typ i informacja o współdzieleniu są zapisane lokalnie dla wybranej karty. Numer sieci przeznaczony do kolejnego pomiaru nie jest zapisywany w profilu. Migawka utrwala kontekst faktycznie wybranego okna. Porównanie w czasie przy zadeklarowanym numerze wymaga zgodności identyfikatora karty, przedziału, protokołu i numeru. Reguły trendów sprawdzają też jakość próbek i porównywalność liczników. Ponowne połączenie z tym samym serwerem nie jest potwierdzane przez Nexorę.

W trakcie okna zmiana tożsamości, adresów lub stanu obserwowanego tunelu unieważnia ciągłość. Aplikacja pozostawia wcześniejsze dane z ograniczeniem i nie przechodzi automatycznie na inną kartę. Rozłączenia i powroty pomiędzy próbkami mogą pozostać niewidoczne. Po zmianie obiektu odśwież wybór i przeprowadź nowy pomiar.

Zatwierdzona polityka WAN dla dedykowanego tunelu wymaga właściwego GUID, numeru sieci, rodziny i aktualnego przedziału czasu. Ustawienie numeru nie jest zgodą na kontrolę online. Kontrola jest domyślnie wyłączona. Dla tunelu wymaga osobnego, jednorazowego zatwierdzenia konfiguracji i interfejsu. [Instrukcja HTTPS](INTERNET_PL.md) opisuje dokładny zakres ewentualnego wniosku.

## Odniesienia

- [Typy VPN w Windows](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/vpn/vpn-connection-type) i [reguły routingu VPN](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/vpn/vpn-routing) opisują m.in. różnice między wtyczkami i wbudowanym klientem. Wtyczka może wyglądać jak SSTP mimo innego protokołu.
- [Microsoft MIB_IPFORWARD_ROW2](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/ns-netioapi-mib_ipforward_row2) opisuje metrykę trasy względem metryki interfejsu. [MIB_IF_ROW2](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/ns-netioapi-mib_if_row2) opisuje identyfikatory i stan interfejsu.
- [OpenVPN 2.6](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual.html) opisuje sterowniki Windows oraz warianty `redirect-gateway def1` i `ipv6`.
- [Porównanie IPsec oraz SSL VPN w FortiClient](https://docs.fortinet.com/document/forticlient/7.4.4/administration-guide/678449/ipsec-and-ssl-vpn-feature-comparison) i [konfiguracja SSL VPN](https://docs.fortinet.com/document/forticlient/7.4.4/administration-guide/205286/configuring-an-ssl-vpn-connection) dotyczą konkretnych wersji klienta i bramy. Obsługa danego typu tunelu po stronie operatora zależy od tej pary wersji.

