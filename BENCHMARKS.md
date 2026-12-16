# Nexora Portable · pomiary wydajności P62

**Wybór dla Windows x64 — D3D12.** Na tej konfiguracji przy 500 węzłach p95 odstępu między klatkami wyniósł 6,29 ms na karcie dedykowanej i 6,25 ms na iGPU. Przy OpenGL wynik wyniósł 45,36 ms. Próg 33 ms przekroczyła tylko wersja OpenGL. Uruchomienie OpenGL było zwykle krótsze, a zbiór roboczy mniejszy. D3D12 zachował płynność mapy i zużywał mniej pamięci prywatnej. Do pakietu trafia jeden program.

## Środowisko i interpretacja

16 grudnia 2026 r., Windows 11 Pro x64 10.0.26300.9974, Ryzen 5 7600X (6 rdzeni, 12 wątków), 33 343 795 200 B pamięci dostępnej dla systemu, lokalny SSD. Ekrany 1920 × 1080 przy 75 i 144 Hz. Obszar testu 1366 × 724. Równolegle trwała próba długotrwała DEMO z około 100 s bezczynności między sekwencjami. Nie wyłączano usług systemu.

| Wariant | Karta i wersja sterownika | Bajty EXE | SHA-256 |
|---|---|---:|---|
| D3D12 | Radeon RX 7800 XT, 32.0.32029.2010 | 34 435 072 | `d16d62dc779d33f64acbc3877246dc102c3e7c37cdd6b1accd33190c06f06075` |
| D3D12 iGPU | Radeon Graphics, 32.0.21045.29003 | 34 435 072 | ten sam plik |
| OpenGL 3.3 | RX 7800 XT, kontekst 26.11.2.261114 | 30 045 696 | `28f5149c554291c4b158b0d92c00a4b47d34db8e22dbac178a00d03d12541edd` |

- Dla pustego projektu najwyższy zmierzony WS po pierwszym otwarciu D3D12 wyniósł 152,25 MB na RX oraz 199,62 MB na iGPU. Zapas do 200 MB dla iGPU to tylko 0,38 MB. Inny sterownik lub rozmiar okna może go wyczerpać. Tabela pokazuje stan po uspokojeniu procesu. Największy zarejestrowany szczyt WS pustego projektu D3D12 w obu trybach uruchamiania to 152,58 MB na RX i 199,67 MB na iGPU.
- Przy 10 000 aktywów i 500 grupach p95 wyniósł 6,28 ms na obu kartach D3D12. Pierwsze otwarcie pulpitu miało p95 1,664 s na RX oraz 1,763 s na iGPU. Ponowne otwarcia osiągnęły odpowiednio 1,752 s i 1,838 s. Dane dotyczą grafu testowego o określonej gęstości. Dla gęstych grafów i wszystkich etykiet rozwiniętych nie ma takiej gwarancji.
- Stanowisko referencyjne 4 rdzenie, 8 GB, iGPU i sesja RDP pozostają **BLOCKED**. Pomiary pokazują wyniki stanowiska dostępnego. Nie wykonano startu bezpośrednio po zimnym rozruchu systemu z wyczyszczonymi buforami.

## Metoda

1. Trzy warianty, osiem liczności i po pięć powtórzeń dały 120 przebiegów wsadowych oraz 240 uruchomień GUI. Każda para pracowała na tym samym pliku DEMO. Weryfikator porównał skróty danych wejściowych i grafu dla każdej liczności, zbadał treść CSV i GraphML oraz sprawdził rozmiar grafu i ruch widoku. Wszystkie 120 zestawów przeszło te kontrole.
2. Pierwszy proces używa nowego profilu, drugi wczytuje dane po restarcie. System zachowuje bufor plików i sterownika. Czas od powstania procesu do pierwszej obsługi wejścia po narysowaniu okna lub pulpitu mierzy pętlę aplikacji. Faktyczna prezentacja obrazu przez monitor może nastąpić później.
3. Po otwarciu projektu mierzono 4 s bezczynności. Zużycie CPU to różnica czasu jądra i użytkownika procesu łącznie, podzielona przez długość okna. Rozdzielczość zegara Windows ogranicza wykrywanie małych wartości. Wynik 0,000% może oznaczać czas krótszy niż jeden krok pomiaru.
4. Od 1 do 500 aktywów widoczne są indywidualne węzły. Powyżej 500 następuje agregacja po 20. Skrypt przesuwa mapę środkowym przyciskiem, sprawdza realną zmianę położenia widoku, odrzuca 12 pierwszych odstępów i dla każdej serii uzyskuje 1360 pomiarów. Są to odstępy w pętli renderowania, bez gwarancji fizycznego odświeżenia ekranu z taką samą częstotliwością.
5. Percentyl p95 jest elementem o numerze zaokrąglonym w górę z 0,95 × n w uporządkowanej próbie numerowanej od 1. Przy pięciu pomiarach p95 to maksimum. W tabeli ruchu mapy podano też wyniki z osobnych procesów.

[Surowe pomiary i metadane](validation/results/performance.json) wystarczą do odtworzenia tabel poleceniem `python validation/benchmarks.py validation/results/performance.json tabela.md` w repozytorium. Do ponownego pomiaru służą `scripts/Test-Performance.ps1` z parametrami `-IncludeIntegrated -Trials 5 -Frames 148 -IdleMilliseconds 4000` i ścieżkami obu plików oraz `validation/performance.py` z `--series`. [Instrukcja budowania](docs/BUILD.md) opisuje oba warianty.

## Uruchomienie

Mediana / p95 w ms od startu procesu. Pierwsze otwarcie i ponowne otwarcie tego samego projektu mają osobne procesy.

| Wariant | N | Okno · pierwsze | Okno · ponowne | Pulpit · pierwsze | Pulpit · ponowne |
|---|---:|---:|---:|---:|---:|
| D3D12 | 0 | 469,9 / 521,2 | 454,7 / 464,1 | 538,2 / 592,6 | 511,1 / 528,4 |
| D3D12 | 10 | 480,9 / 574,8 | 459,3 / 580,3 | 553,2 / 644,8 | 516,2 / 650,1 |
| D3D12 | 50 | 459,4 / 482,7 | 455,3 / 466,0 | 537,7 / 562,7 | 512,5 / 532,9 |
| D3D12 | 100 | 452,5 / 501,8 | 453,5 / 556,9 | 528,3 / 590,9 | 520,9 / 632,8 |
| D3D12 | 500 | 449,0 / 491,8 | 440,4 / 484,0 | 579,6 / 624,8 | 534,4 / 598,1 |
| D3D12 | 1000 | 442,7 / 468,9 | 465,0 / 483,5 | 625,0 / 646,1 | 622,1 / 639,4 |
| D3D12 | 5000 | 446,7 / 514,6 | 461,4 / 511,8 | 969,5 / 1135,1 | 998,4 / 1147,7 |
| D3D12 | 10000 | 471,1 / 493,6 | 477,9 / 517,5 | 1596,8 / 1663,8 | 1637,5 / 1752,1 |
| D3D12 iGPU | 0 | 516,3 / 584,1 | 504,8 / 578,8 | 581,6 / 652,4 | 567,2 / 640,4 |
| D3D12 iGPU | 10 | 515,4 / 542,9 | 507,5 / 558,0 | 584,4 / 612,6 | 575,5 / 624,0 |
| D3D12 iGPU | 50 | 517,2 / 549,8 | 493,6 / 615,4 | 591,1 / 629,1 | 563,7 / 695,4 |
| D3D12 iGPU | 100 | 497,2 / 539,9 | 523,4 / 528,6 | 578,8 / 612,9 | 599,0 / 609,8 |
| D3D12 iGPU | 500 | 501,6 / 519,4 | 489,8 / 501,1 | 607,0 / 625,6 | 586,6 / 598,6 |
| D3D12 iGPU | 1000 | 511,4 / 532,7 | 505,8 / 524,8 | 647,4 / 699,6 | 640,1 / 690,2 |
| D3D12 iGPU | 5000 | 506,2 / 531,3 | 493,9 / 516,8 | 1104,3 / 1175,3 | 1055,8 / 1185,2 |
| D3D12 iGPU | 10000 | 517,3 / 558,5 | 523,5 / 586,1 | 1654,6 / 1762,5 | 1667,3 / 1838,0 |
| OpenGL | 0 | 201,9 / 570,1 | 208,1 / 213,8 | 336,1 / 659,4 | 345,5 / 393,9 |
| OpenGL | 10 | 207,2 / 232,1 | 195,4 / 232,8 | 348,8 / 361,5 | 332,3 / 371,9 |
| OpenGL | 50 | 193,3 / 219,9 | 201,6 / 214,4 | 320,1 / 363,5 | 345,2 / 376,7 |
| OpenGL | 100 | 190,1 / 231,2 | 195,6 / 200,3 | 334,0 / 402,3 | 332,4 / 343,9 |
| OpenGL | 500 | 187,9 / 191,9 | 197,7 / 204,8 | 354,8 / 394,1 | 357,1 / 404,9 |
| OpenGL | 1000 | 194,3 / 198,4 | 203,8 / 208,9 | 419,2 / 437,4 | 448,1 / 460,8 |
| OpenGL | 5000 | 196,1 / 214,6 | 201,9 / 214,3 | 827,5 / 933,6 | 828,3 / 936,9 |
| OpenGL | 10000 | 197,6 / 208,4 | 197,3 / 208,0 | 1337,8 / 1388,4 | 1419,7 / 1449,2 |

## Pamięć i bezczynność

Mediana / p95 na końcu okna bezczynności. MB oznacza 1 000 000 bajtów. CPU podano jako procent czasu jednego logicznego procesora. WS to zbiór roboczy. P oznacza pierwsze otwarcie, K kolejne.

| Wariant | N | Prywatna P | Prywatna K | WS P | WS K | CPU P, % | CPU K, % |
|---|---:|---:|---:|---:|---:|---:|---:|
| D3D12 | 0 | 139,45 / 141,25 | 138,25 / 139,10 | 152,13 / 152,25 | 152,04 / 152,38 | 0,000 / 0,000 | 0,000 / 0,000 |
| D3D12 | 10 | 141,07 / 141,46 | 140,21 / 141,45 | 152,65 / 152,72 | 152,47 / 152,59 | 0,000 / 0,391 | 0,000 / 0,000 |
| D3D12 | 50 | 141,11 / 141,96 | 139,43 / 140,01 | 153,54 / 153,93 | 153,52 / 153,95 | 0,000 / 0,000 | 0,000 / 0,391 |
| D3D12 | 100 | 141,33 / 143,97 | 140,85 / 143,07 | 154,84 / 154,95 | 154,56 / 154,95 | 0,000 / 0,391 | 0,000 / 0,000 |
| D3D12 | 500 | 149,86 / 151,81 | 150,25 / 150,74 | 162,87 / 163,02 | 162,66 / 163,01 | 0,000 / 0,391 | 0,000 / 0,000 |
| D3D12 | 1000 | 160,39 / 161,86 | 161,23 / 161,32 | 172,54 / 172,77 | 172,32 / 172,75 | 0,000 / 0,391 | 0,000 / 0,000 |
| D3D12 | 5000 | 246,35 / 248,47 | 247,66 / 248,87 | 250,08 / 250,79 | 250,17 / 250,55 | 0,000 / 0,000 | 0,000 / 0,000 |
| D3D12 | 10000 | 353,74 / 354,18 | 353,59 / 354,48 | 345,99 / 346,48 | 346,21 / 346,68 | 0,000 / 0,781 | 0,000 / 0,391 |
| D3D12 iGPU | 0 | 173,88 / 174,89 | 173,78 / 175,01 | 199,40 / 199,62 | 199,41 / 199,55 | 0,000 / 0,000 | 0,000 / 0,391 |
| D3D12 iGPU | 10 | 172,86 / 174,87 | 174,63 / 176,07 | 200,02 / 200,11 | 199,88 / 200,09 | 0,000 / 0,000 | 0,000 / 0,000 |
| D3D12 iGPU | 50 | 174,78 / 174,85 | 173,60 / 175,74 | 200,62 / 200,89 | 200,67 / 200,96 | 0,000 / 0,390 | 0,000 / 0,000 |
| D3D12 iGPU | 100 | 176,17 / 177,48 | 176,67 / 177,10 | 201,89 / 202,36 | 201,69 / 201,90 | 0,000 / 0,000 | 0,000 / 0,000 |
| D3D12 iGPU | 500 | 184,70 / 185,70 | 184,24 / 185,80 | 209,89 / 210,00 | 209,74 / 210,42 | 0,000 / 0,000 | 0,000 / 0,391 |
| D3D12 iGPU | 1000 | 194,55 / 196,35 | 194,69 / 195,33 | 219,67 / 220,00 | 219,67 / 219,73 | 0,000 / 0,000 | 0,000 / 0,391 |
| D3D12 iGPU | 5000 | 281,64 / 283,34 | 281,15 / 283,36 | 297,41 / 297,93 | 297,62 / 297,81 | 0,000 / 0,391 | 0,000 / 0,391 |
| D3D12 iGPU | 10000 | 387,14 / 388,43 | 387,62 / 388,56 | 393,17 / 393,75 | 393,11 / 393,40 | 0,000 / 0,781 | 0,000 / 0,000 |
| OpenGL | 0 | 220,46 / 282,12 | 220,34 / 220,59 | 118,00 / 174,06 | 117,83 / 118,18 | 0,000 / 0,000 | 0,000 / 0,000 |
| OpenGL | 10 | 220,48 / 220,82 | 220,66 / 220,82 | 119,29 / 119,68 | 119,15 / 119,64 | 0,000 / 0,000 | 0,000 / 0,000 |
| OpenGL | 50 | 221,66 / 221,90 | 221,82 / 222,13 | 120,33 / 120,72 | 120,36 / 120,70 | 0,000 / 0,391 | 0,000 / 0,391 |
| OpenGL | 100 | 222,81 / 223,19 | 222,85 / 223,09 | 121,66 / 122,04 | 121,50 / 121,61 | 0,000 / 0,781 | 0,000 / 0,391 |
| OpenGL | 500 | 231,12 / 231,32 | 231,10 / 231,49 | 129,63 / 129,92 | 129,87 / 129,96 | 0,000 / 0,000 | 0,000 / 0,391 |
| OpenGL | 1000 | 241,12 / 241,35 | 241,34 / 241,54 | 139,86 / 140,15 | 140,10 / 140,39 | 0,000 / 0,781 | 0,000 / 0,391 |
| OpenGL | 5000 | 328,03 / 328,20 | 328,03 / 328,35 | 219,74 / 221,59 | 219,93 / 220,66 | 0,000 / 0,000 | 0,000 / 0,391 |
| OpenGL | 10000 | 434,28 / 434,55 | 434,36 / 434,72 | 319,21 / 319,44 | 319,12 / 322,32 | 0,000 / 0,000 | 0,000 / 1,952 |

## Ruch mapy

Mediana / p95 odstępów między klatkami w ms w całej serii i mediana / p95 z percentyli poszczególnych przebiegów. Ostatnia kolumna wskazuje najwyższy p95 z jednego procesu. Przy N = 0 nie ma przesuwania.

| Wariant | N | Widoczne węzły | Odstępy | Klatka | p95 procesów | Najwyższy p95 |
|---|---:|---:|---:|---:|---:|---:|
| D3D12 | 10 | 10 | 1360 | 6,06 / 6,31 | 6,29 / 6,37 | 6,37 |
| D3D12 | 50 | 50 | 1360 | 6,06 / 6,28 | 6,27 / 6,53 | 6,53 |
| D3D12 | 100 | 100 | 1360 | 6,06 / 6,29 | 6,30 / 6,46 | 6,46 |
| D3D12 | 500 | 500 | 1360 | 6,06 / 6,29 | 6,28 / 7,25 | 7,25 |
| D3D12 | 1000 | 50 | 1360 | 6,06 / 6,25 | 6,25 / 6,39 | 6,39 |
| D3D12 | 5000 | 250 | 1360 | 6,06 / 6,28 | 6,25 / 6,49 | 6,49 |
| D3D12 | 10000 | 500 | 1360 | 6,06 / 6,28 | 6,26 / 7,14 | 7,14 |
| D3D12 iGPU | 10 | 10 | 1360 | 6,06 / 6,29 | 6,29 / 6,49 | 6,49 |
| D3D12 iGPU | 50 | 50 | 1360 | 6,05 / 6,30 | 6,32 / 6,36 | 6,36 |
| D3D12 iGPU | 100 | 100 | 1360 | 6,06 / 6,24 | 6,23 / 6,31 | 6,31 |
| D3D12 iGPU | 500 | 500 | 1360 | 6,05 / 6,25 | 6,25 / 6,36 | 6,36 |
| D3D12 iGPU | 1000 | 50 | 1360 | 6,06 / 6,25 | 6,23 / 6,40 | 6,40 |
| D3D12 iGPU | 5000 | 250 | 1360 | 6,06 / 6,27 | 6,25 / 6,36 | 6,36 |
| D3D12 iGPU | 10000 | 500 | 1360 | 6,05 / 6,28 | 6,27 / 6,54 | 6,54 |
| OpenGL | 10 | 10 | 1360 | 31,14 / 45,50 | 45,44 / 45,85 | 45,85 |
| OpenGL | 50 | 50 | 1360 | 31,07 / 33,04 | 38,73 / 45,69 | 45,69 |
| OpenGL | 100 | 100 | 1360 | 31,09 / 45,24 | 45,49 / 45,96 | 45,96 |
| OpenGL | 500 | 500 | 1360 | 31,11 / 45,36 | 45,30 / 45,97 | 45,97 |
| OpenGL | 1000 | 50 | 1360 | 31,15 / 45,45 | 45,53 / 45,88 | 45,88 |
| OpenGL | 5000 | 250 | 1360 | 31,13 / 45,49 | 45,48 / 46,01 | 46,01 |
| OpenGL | 10000 | 500 | 1360 | 31,09 / 32,49 | 39,08 / 45,62 | 45,62 |

## Etapy przetwarzania

Mediana / p95 w ms w procesie wsadowym. Są to etapy procesora i operacji na plikach. Różnic między wierszami nie należy przypisywać samej karcie graficznej.

| Wariant | N | Import | Graf | Układ | Agregacja | CSV | GraphML | Zapis | Odczyt |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| D3D12 | 0 | 1,42 / 4,59 | 0,01 / 0,02 | 0,01 / 0,01 | 0,00 / 0,00 | 1,90 / 2,00 | 1,19 / 2,21 | 34,17 / 36,92 | 9,23 / 11,64 |
| D3D12 | 10 | 8,05 / 12,32 | 0,07 / 0,08 | 0,02 / 0,02 | 0,02 / 0,03 | 1,21 / 1,38 | 1,34 / 1,38 | 32,37 / 34,94 | 9,10 / 10,54 |
| D3D12 | 50 | 8,71 / 10,74 | 0,31 / 0,38 | 0,08 / 0,09 | 0,07 / 0,09 | 1,27 / 1,54 | 1,94 / 2,46 | 34,18 / 40,22 | 10,65 / 12,16 |
| D3D12 | 100 | 13,56 / 14,10 | 0,63 / 0,86 | 0,16 / 0,28 | 0,14 / 0,20 | 1,89 / 1,96 | 1,88 / 3,13 | 36,05 / 41,71 | 12,71 / 15,38 |
| D3D12 | 500 | 23,40 / 29,15 | 3,25 / 4,51 | 0,88 / 1,12 | 0,73 / 0,96 | 2,71 / 4,06 | 4,44 / 7,06 | 58,91 / 66,71 | 34,62 / 42,18 |
| D3D12 | 1000 | 42,16 / 44,44 | 7,89 / 9,32 | 1,97 / 2,19 | 1,88 / 2,38 | 4,39 / 4,79 | 7,41 / 7,89 | 94,42 / 103,53 | 68,46 / 69,17 |
| D3D12 | 5000 | 179,95 / 199,59 | 51,38 / 52,09 | 13,03 / 15,71 | 10,62 / 13,81 | 18,35 / 22,50 | 32,30 / 43,29 | 698,23 / 723,42 | 395,73 / 436,93 |
| D3D12 | 10000 | 349,03 / 381,85 | 102,39 / 113,20 | 29,25 / 32,96 | 23,39 / 27,68 | 32,13 / 36,18 | 58,63 / 65,03 | 1550,36 / 1799,51 | 921,31 / 1101,92 |
| D3D12 iGPU | 0 | 1,28 / 1,48 | 0,01 / 0,02 | 0,00 / 0,01 | 0,00 / 0,00 | 1,76 / 2,08 | 1,12 / 1,63 | 32,33 / 39,68 | 8,37 / 9,74 |
| D3D12 iGPU | 10 | 8,34 / 12,02 | 0,07 / 0,10 | 0,02 / 0,03 | 0,02 / 0,08 | 1,17 / 2,66 | 1,31 / 1,79 | 35,85 / 36,37 | 9,10 / 9,70 |
| D3D12 iGPU | 50 | 10,13 / 12,79 | 0,31 / 0,40 | 0,08 / 0,09 | 0,07 / 0,07 | 1,49 / 1,84 | 1,99 / 2,50 | 36,27 / 39,79 | 11,37 / 13,41 |
| D3D12 iGPU | 100 | 13,19 / 15,02 | 0,60 / 0,63 | 0,19 / 0,19 | 0,13 / 0,14 | 1,99 / 2,41 | 2,10 / 2,51 | 38,83 / 43,07 | 12,95 / 14,86 |
| D3D12 iGPU | 500 | 25,24 / 28,15 | 3,55 / 4,43 | 0,94 / 1,36 | 0,87 / 0,93 | 3,04 / 3,41 | 4,72 / 5,13 | 59,64 / 68,91 | 34,78 / 37,74 |
| D3D12 iGPU | 1000 | 43,43 / 60,71 | 8,50 / 11,79 | 2,34 / 3,46 | 2,01 / 2,50 | 4,74 / 6,56 | 8,34 / 9,89 | 99,52 / 120,49 | 72,13 / 85,03 |
| D3D12 iGPU | 5000 | 189,97 / 225,62 | 49,81 / 58,91 | 13,91 / 15,99 | 11,67 / 13,94 | 17,65 / 20,05 | 30,99 / 33,71 | 689,72 / 790,25 | 415,15 / 486,14 |
| D3D12 iGPU | 10000 | 395,80 / 424,45 | 115,62 / 120,30 | 32,99 / 37,54 | 25,00 / 26,38 | 32,87 / 34,78 | 59,10 / 119,49 | 1547,95 / 1761,93 | 855,23 / 996,10 |
| OpenGL | 0 | 1,58 / 1,60 | 0,06 / 0,06 | 0,01 / 0,01 | 0,01 / 0,01 | 2,17 / 2,43 | 1,37 / 1,61 | 34,36 / 39,13 | 9,41 / 12,53 |
| OpenGL | 10 | 8,80 / 12,88 | 0,12 / 0,14 | 0,04 / 0,05 | 0,03 / 0,05 | 1,12 / 1,38 | 1,38 / 2,25 | 34,39 / 39,55 | 9,66 / 11,32 |
| OpenGL | 50 | 9,63 / 14,96 | 0,39 / 0,58 | 0,12 / 0,19 | 0,09 / 0,15 | 1,39 / 2,60 | 2,22 / 3,39 | 34,24 / 42,94 | 11,01 / 11,97 |
| OpenGL | 100 | 13,96 / 14,62 | 0,71 / 0,92 | 0,24 / 0,26 | 0,17 / 0,19 | 1,69 / 1,88 | 1,88 / 2,25 | 38,42 / 45,80 | 13,36 / 15,47 |
| OpenGL | 500 | 23,88 / 29,89 | 3,30 / 4,48 | 0,96 / 1,17 | 0,75 / 1,18 | 2,58 / 3,47 | 4,53 / 4,96 | 55,11 / 60,63 | 33,61 / 37,42 |
| OpenGL | 1000 | 42,32 / 46,55 | 8,06 / 8,51 | 2,28 / 2,35 | 1,90 / 2,02 | 4,36 / 5,04 | 7,53 / 62,05 | 93,34 / 124,07 | 65,17 / 70,18 |
| OpenGL | 5000 | 181,03 / 210,03 | 53,03 / 60,89 | 15,09 / 17,30 | 12,12 / 13,88 | 19,86 / 23,48 | 33,82 / 48,74 | 768,91 / 818,94 | 430,36 / 469,73 |
| OpenGL | 10000 | 355,07 / 395,94 | 103,87 / 123,04 | 28,49 / 43,04 | 24,29 / 30,60 | 31,02 / 36,78 | 59,32 / 69,78 | 1668,73 / 1771,76 | 890,12 / 1015,45 |
