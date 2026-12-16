# Nexora

## Archiwum P63 · Nexora Portable · Windows x64

[**Pobierz Nexora-Portable.zip**](https://github.com/dYoxNow/Nexora/releases/download/v1.0.0-rc.1-archive/Nexora-Portable.zip) · [Sam Nexora.exe](https://github.com/dYoxNow/Nexora/releases/download/v1.0.0-rc.1-archive/Nexora.exe) · [SHA-256](https://github.com/dYoxNow/Nexora/releases/download/v1.0.0-rc.1-archive/SHA256SUMS.txt)

**1.0.0-rc.1 · P63 · 16 grudnia 2026**. Wersja do oceny, bez podpisu Authenticode i bez dopuszczenia produkcyjnego. ZIP zawiera również instrukcje, licencje, rejestr oraz 18 raportów DEMO. Rozpakuj całość, uruchom `Nexora.exe` i wybierz **Otwórz przykład**. [Wyniki P63](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/TEST_REPORT.md) · [Macierz odbioru](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/RELEASE_CHECKLIST.md).

`SHA-256 Nexora.exe  8e0b879f5581754a5ab3677d4d1a1116718109a0b8c6e8ff154e5bb5dc940fd2`

## Bieżąca kompilacja

Pakiet budowany lokalnie zawiera EXE, licencje, SBOM, README i instrukcję po polsku. Jego sumy kontrolne znajdziesz w `SHA256SUMS.txt` obok ZIP. Raporty DEMO dołączono wyłącznie do archiwum P63.

Natywna aplikacja Windows x64 do pasywnych audytów IT/OT i prowadzenia dokumentacji obiektu. Gromadzi lokalne dane Windows oraz zatwierdzone materiały operatora, odtwarza relacje z uwzględnieniem źródeł i tworzy wersjonowane raporty. Nie wymaga instalacji, konta, Office ani Nmap.

**1.0.0-rc.1 · kandydat w trakcie odbioru.** [Warunki dopuszczenia](KNOWN_LIMITATIONS.md) i [wyniki testów](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/TEST_REPORT.md) są rozdzielone. Do zapoznania się z działaniem wybierz **Otwórz przykład**. To oddzielny projekt PV 5 MW z danymi DEMO.

## Uruchamianie

1. Rozpakuj paczkę Portable albo zbuduj plik według [instrukcji](docs/BUILD.md). Sprawdź jego sumę SHA-256. Uruchom `Nexora.exe` z katalogu lokalnego w sesji standardowego użytkownika.
2. Utwórz projekt lub otwórz plik `.nexora`. Dla danych poufnych włącz szyfrowanie przed pierwszym zapisem i przechowuj hasło niezależnie od pliku.
3. Potwierdź zakres w **Interfejsach Windows**. Wybierz **Rozpocznij audyt**. Weryfikuj źródła i ograniczenia przed zatwierdzeniem raportu. Brak danych nie potwierdza braku urządzeń ani spełnienia wymagań.

| Temat | Dokument |
|---|---|
| Obsługa | [Instrukcja po polsku](docs/INSTRUKCJA_PL.md) · [English guide](docs/GUIDE_EN.md) |
| Zakres projektu | [Specyfikacja 2.0](docs/SPEC_V2_PL.md) · [Archiwum 1.0](docs/SPEC_PL.md) · [Plan](PLAN.md) · [Stan](STATUS.md) · [Decyzje](DECISIONS.md) |
| Źródła i pomiary | [Import](docs/IMPORT_PL.md) · [Pomiary](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/docs/POMIAR_PL.md) · [VPN](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/docs/VPN_PL.md) · [HTTPS](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/docs/INTERNET_PL.md) |
| Dowody i ochrona | [KSC](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/docs/KSC_PL.md) · [Pakiety aktualizacji](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/docs/PAKIETY_PL.md) · [Odzyskiwanie](https://github.com/dYoxNow/Nexora/blob/v1.0.0-rc.1-archive/docs/ODZYSKIWANIE_PL.md) |
| Bezpieczeństwo | [Hasła i klucze](docs/BEZPIECZENSTWO_PL.md) · [Zgodność z Windows](docs/COMPATIBILITY.md) |
| Skład aplikacji | [Architektura](docs/ARCHITECTURE.md) · [Źródła](docs/SOURCES.md) · [Budowa](docs/BUILD.md) · [Licencje składników](docs/LICENCJE_PL.md) |

## English

Portable, offline-first Windows desktop application for passive IT/OT documentation. Select **PL** on the project screen to switch to English, then **Open sample** to explore the isolated solar farm example. Review the selected adapters before you start an audit. Live data, credentials, exported projects and build caches are excluded from this repository. This release candidate is undergoing validation. See the [English operator guide](docs/GUIDE_EN.md) and [known limitations](KNOWN_LIMITATIONS.md).

## Repozytorium

`src` zawiera kod Rust, `native` manifest i składniki Windows, `assets` zasoby, a `licensing` źródła informacji licencyjnych. Testy i ich dane znajdują się w `tests` i `fixtures`. [Walidatory 1.x](https://github.com/dYoxNow/Nexora/tree/v1.0.0-rc.1-archive/validation) są dostępne w archiwum. Skrypty PowerShell są w `scripts`. Pliki DEMO zawierają sztuczne identyfikatory i kontrolne ciągi testowe. Żadna fraza testowa nie nadaje się do ochrony rzeczywistych danych.
