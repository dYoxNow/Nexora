# Ograniczenia i warunki wydania

Ten dokument jest aktualizowany w trakcie pracy. Wyjściowo wszystkie niewykonane testy mają status NOT RUN.

- Dostępne stanowisko jest już używanym komputerem z Windows 11. Nie dowodzi zachowania na czystym Windows 10 ani 11. Nie znaleziono aktywnego polecenia Get-VM ani Windows Sandbox. Wirtualizacja raportowana przez procesor systemowy nie daje dostępu do czystych obrazów.
- Do walidacji integracji online potrzebne są zatwierdzone środowiska. Pasywny audyt tego komputera wyklucza próbę HTTPS, uruchomienie skanera oraz przechwytywanie ruchu.
- Weryfikacja źródeł prawa i dystrybucji nie rozstrzyga kwalifikacji konkretnego przedsiębiorstwa. Ocenę prawną trzeba rozdzielić od wykrywania braków w dokumentacji.
- Trwa implementacja. Brak dopuszczenia wydania. Szczegóły w TEST_REPORT.md oraz RELEASE_CHECKLIST.md.

## Potwierdzone ograniczenia stanowiska · 16 grudnia 2026

Właściciel potwierdził brak odrębnego laboratorium i poprosił o udokumentowanie blokad przy kontynuacji pozostałych prób. Obowiązują warunki odbioru z §19. Wyniki lokalne dotyczą dokładnie wymienionego środowiska. Test kontrolowanego błędu nie zastępuje testu normalnego przebiegu.

| Próba | Powód blokady i granice zebranych dowodów | Status |
|---|---|---|
| Czysty Windows 10 x64 oraz czysty Windows 11 x64, offline i bez narzędzi programistycznych | Brak maszyn i obrazów. Lokalne sprawdzenie nagłówków PE, importów DLL, własności katalogu i uruchamianie pojedynczego EXE nie rozstrzyga kompatybilności z innymi wydaniami Windows. Szczególnej weryfikacji wymaga ABI obsługi wyjątków. | BLOCKED |
| Przeniesienie odłączonego projektu na inne urządzenie | Brak drugiej maszyny. Kopia w innej przestrzeni roboczej pozwala sprawdzić samowystarczalność pakietu na bieżącym systemie. | BLOCKED |
| Testy na systemach operacyjnych PL, EN i w trzecim języku, przeniesiony folder Pobrane i prawdziwa synchronizacja | Zmiana języka aplikacji, programowa zmiana skali i testowy katalog o nazwie z Unicode nie zmieniają systemu, jego ustawień regionalnych, znanych folderów ani stanu chmury. | BLOCKED dla niedostępnych środowisk |
| Konfiguracja sprzętowa 4 rdzenie, 8 GB RAM, iGPU i sesja RDP | Brak takiej maszyny i sesji. Pomiary na fizycznie dostępnej grafice zintegrowanej oraz dedykowanej w tym komputerze dotyczą tylko bieżącego zestawu. | BLOCKED dla wskazanej konfiguracji |
| Zapis po odłączeniu nośnika USB, utrata USB Ethernet podczas okna, równoczesna utrata i ponowne użycie indeksu karty w Windows | Brak dedykowanego nośnika i izolowanego interfejsu do odłączenia. Nie zmieniano sieci i nie odpinano sprzętu właściciela. | BLOCKED |
| Rejestracja i przerwanie własnej sesji Pktmon, odmowa UAC na żywo, cudza sesja | §11 wymaga izolacji. Na bieżącym komputerze wolno użyć pasywnych tabel i liczników oraz odczytać dostępne metadane. Nie zainicjowano przechwytywania. | BLOCKED |
| Zatwierdzony punkt HTTPS | Brak uprawnionego środowiska, w §8 i §13 wyłączono próby sieciowe na tym komputerze. Lokalne sprawdzanie parametrów i rozpoznawanie odpowiedzi nie potwierdza rzeczywistej dostępności. | BLOCKED |
| Nmap z rzeczywistą instalacją i niedostępnym wpisem rejestru Windows | Nie doinstalowywano Nmap ani Npcap i nie modyfikowano rejestru. Wersje zasobów PE i ścieżki można sprawdzić na kontrolowanych plikach. | BLOCKED dla rzeczywistej instalacji |
| Ocena obowiązków konkretnego podmiotu | Brak danych, pełnomocnictwa, umowy i kwalifikacji rzeczywistego podmiotu. Warianty DEMO służą nauce. Program nie wydaje certyfikatów. | MANUAL_REVIEW |

Podpis Authenticode właściciela wymaga jego certyfikatu. Narzędzia budowania przewidują podpis przed pomiarem skrótu i odbiorem. Nie wygenerowano zastępczego certyfikatu. Zgodnie z §9 zapewnienie opcji podpisu nie oznacza obowiązku podpisania kluczem bez zgody właściciela.

