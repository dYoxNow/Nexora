# Windows x64 · zakres weryfikacji

> Dokument dotyczy archiwalnej wersji 1.x. Bieżące działanie opisuje [instrukcja 2.0](INSTRUKCJA_PL.md).

16 grudnia 2026 · 1.0.0-rc.1 · D3D12 · SHA-256 `d16d62dc779d33f64acbc3877246dc102c3e7c37cdd6b1accd33190c06f06075`

Wykonano testy procesu na używanym Windows 11 Pro x64 10.0.26300.9974, na uprawnieniach zwykłego użytkownika. Do [budowania](BUILD.md) i walidacji na tym komputerze przygotowano narzędzia deweloperskie. Wymagania uruchomienia na czystych Windows 10 i 11 mają status **BLOCKED**.

## Druga metoda sprawdzenia

`validation/compatibility.py` odczytuje z `llvm-readobj --coff-imports` wszystkie bezpośrednio importowane pary DLL i nazwa oraz porównuje je z krótkimi obiektami importowymi x64 w bibliotekach UM i UCRT trzech wydań SDK. Sprawdza architekturę i brak opóźnionych importów w zestawieniu. Nie instaluje SDK i nie wykonuje badanych bibliotek. W szczególności nie zmienia bibliotek systemowych.

| Pakiet Microsoft.Windows.SDK.CPP.x64 | Pliki .lib | Taka sama nazwa i DLL | Tylko wpis ordinal | Inna biblioteka | Bez potwierdzenia |
|---|---:|---:|---:|---:|---:|
| [10.0.19041.4](https://www.nuget.org/packages/Microsoft.Windows.SDK.CPP.x64/10.0.19041.4) | 457 | 435 | 20 | 6 | 6 |
| [10.0.22621.3233](https://www.nuget.org/packages/Microsoft.Windows.SDK.CPP.x64/10.0.22621.3233) | 463 | 435 | 21 | 5 | 6 |
| [10.0.26100.9457](https://www.nuget.org/packages/Microsoft.Windows.SDK.CPP.x64/10.0.26100.9457) | 462 | 435 | 21 | 5 | 6 |

Każdy wiersz obejmuje te same 467 importów z 33 bibliotek. [Szczegóły z sumami SHA-256 pakietów](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/validation/results/sdk.json) zawierają listy rozbieżności. Dla dwóch wcześniejszych zestawów sprawdzono również SHA-512 według katalogu NuGet i matematyczną poprawność podpisu CMS z podmiotem Microsoft Corporation. Ten test nie weryfikował pełnego łańcucha certyfikacji. Narzędzia i pliki .lib pozostają poza dystrybucją.

W każdej wersji zabrakło potwierdzenia dla `ProcessPrng` z `bcryptprimitives.dll` i pięciu symboli z `api-ms-win-crt-private-l1-1-0.dll`. Są to `_CxxThrowException`, `__CxxFrameHandler3`, `memchr`, `strchr` oraz `strrchr`. Wszystkie pozwoliły na uruchomienie badanego EXE na 26300.9974. Zestaw API może wskazywać inną bibliotekę implementującą funkcję. Ograniczony parser .lib nie rozstrzyga tego mapowania, dostępności niepublicznych kontraktów na starszych systemach ani obecności opcjonalnych komponentów ładowanych dynamicznie. Szczególnej weryfikacji wymagają obsługa wyjątków, D3D12 i różne wersje Pktmon. Więcej o [formacie PE/COFF](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) i [zestawach API Windows](https://learn.microsoft.com/en-us/windows/win32/apiindex/windows-apisets).

Powtórzenie z czytelnymi lokalnymi kopiami trzech pakietów SDK i narzędziem LLVM z zestawu użytego przy budowaniu

```powershell
$packages = Get-ChildItem -LiteralPath $SdkPackages -Filter 'microsoft.windows.sdk.cpp.x64.*.nupkg'
& $Python validation/compatibility.py $Executable $LlvmReadobj $NewReport @($packages.FullName)
if ($LASTEXITCODE) { throw 'Błąd odczytu importów' }
```

## Próba wymagana do odbioru

Przygotuj dwa odizolowane systemy z legalnych obrazów i osobny sprzęt do testów fizycznych. Zanotuj wydanie, build, język, sposób połączenia i sterownik ekranu. Sprawdź najpierw standardowego użytkownika, offline, bez narzędzi deweloperskich, Nmap i dodatkowego środowiska uruchomieniowego. Zweryfikuj skrót, uruchom sam EXE z katalogu tylko do odczytu poza repozytorium i wykonaj pełną ścieżkę z [macierzy](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/RELEASE_CHECKLIST.md). Ponów z przeniesionym projektem bez dostępu do plików wejściowych. Osobno sprawdź zachowanie przez RDP i przy braku możliwości uruchomienia grafiki. W protokole zapisz rzeczywiste błędy startu i brakujące biblioteki.

Na dostępnym stanowisku brak przygotowanych obrazów i aktywnego Windows Sandbox. Dostęp do hipernadzorcy nie zapewnia prawa do użycia dodatkowej kopii systemu. [Instalacja Sandbox](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-install) wymaga zmiany systemu z podniesionymi uprawnieniami. [Wersja ewaluacyjna Windows 11](https://www.microsoft.com/en-us/evalcenter/download-windows-11-enterprise) wymaga rejestracji. Nie zmieniano tych ustawień i nie rejestrowano właściciela stanowiska. Na każdym systemie testy urządzeń i połączeń zewnętrznych wymagają odizolowanego zakresu.
