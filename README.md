# Nexora

Natywna aplikacja Windows x64 do pasywnych audytów IT/OT i prowadzenia dokumentacji obiektu. Gromadzi lokalne dane Windows oraz zatwierdzone materiały operatora, odtwarza relacje z uwzględnieniem źródeł i tworzy wersjonowane raporty. Nie wymaga instalacji, konta, Office ani Nmap.

**1.0.0-rc.1 · trwa weryfikacja.** [Warunki dopuszczenia](KNOWN_LIMITATIONS.md) i [wyniki testów](TEST_REPORT.md) są rozdzielone. Do zapoznania się z działaniem wybierz **Otwórz przykład**. To oddzielny projekt PV 5 MW z danymi DEMO.

## Uruchamianie

1. Zbuduj plik zgodnie z [instrukcją](docs/BUILD.md) i sprawdź jego sumę SHA-256. Uruchom `Nexora.exe` z katalogu lokalnego w sesji standardowego użytkownika.
2. Utwórz projekt lub otwórz plik `.nexora`. Dla danych poufnych włącz szyfrowanie przed pierwszym zapisem i przechowuj hasło niezależnie od pliku.
3. Potwierdź zakres w **Interfejsach Windows**. Wybierz **Rozpocznij audyt**. Weryfikuj źródła i ograniczenia przed zatwierdzeniem raportu. Brak danych nie potwierdza braku urządzeń ani spełnienia wymagań.

| Temat | Dokument |
|---|---|
| Zakres projektu | [Specyfikacja](docs/SPEC_PL.md) · [Plan](PLAN.md) · [Stan](STATUS.md) · [Decyzje](DECISIONS.md) |
| Źródła i pomiary | [Import](docs/IMPORT_PL.md) · [Pomiary](docs/POMIAR_PL.md) · [VPN](docs/VPN_PL.md) · [HTTPS](docs/INTERNET_PL.md) |
| Dowody i ochrona | [KSC](docs/KSC_PL.md) · [Pakiety aktualizacji](docs/PAKIETY_PL.md) · [Odzyskiwanie](docs/ODZYSKIWANIE_PL.md) |
| Skład aplikacji | [Budowa](docs/BUILD.md) · [Licencje składników](docs/LICENCJE_PL.md) |

## English

Portable, offline-first Windows desktop application for passive IT/OT documentation. Select **PL** on the project screen to switch to English, then **Open sample** to explore the isolated solar farm example. Review the selected adapters before you start an audit. Live data, credentials, exported projects and build caches are excluded from this repository. This release candidate is undergoing validation. See [known limitations](KNOWN_LIMITATIONS.md).

## Repozytorium

`src` zawiera kod Rust, `native` manifest i składniki Windows, `assets` zasoby, a `licensing` źródła informacji licencyjnych. Scenariusze demonstracyjne oraz niezależne walidatory znajdują się w `tests`, `fixtures` i `validation`. Skrypty PowerShell są w `scripts`. Pliki DEMO zawierają sztuczne identyfikatory i kontrolne ciągi testowe. Żadna fraza testowa nie nadaje się do ochrony rzeczywistych danych.
