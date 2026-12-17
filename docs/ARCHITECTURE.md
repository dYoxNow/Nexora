# Nexora 2.0 architecture

## Desktop entry points

`src/main.rs` opens the Polish egui workspace with an optional local project. The two build-time modes `--verify-runtime` and `--verify-licenses` run before any GUI initialization. The first checks stack unwinding, thread-local destructors and the linked SQLite version. The second extracts the embedded notices and inventory to a new or empty local directory. Both use the same executable as the operator.

The four views in `src/ui` share a project, current and previous review indices, filters and an optional import job. F5 opens DEMO without a project and opens a file picker for a writable project. A worker parses the selected file. A bounded result channel and an atomic stop flag keep cancellation independent of the UI frame rate. A failed save keeps the review available for **Zapisz kopię**.

## Data path

1. **Input.** `sources/offline.rs` accepts local CSV, XLSX, PCAP and PCAPNG data. Table headers are normalized before validation. Only arp, dhcp, lldp, cdp, fdb, if_mib and bridge sections are accepted. Capture parsing extracts observations and switching records. The review retains source provenance and a SHA-256 digest. Import status does not imply complete address coverage.
2. **DEMO.** `scan::Fixture` implements the scanner interface. `scan::replay` supplies host, service, link and completion events via a bounded 1,024-event channel. Two isolated datasets exercise the same review and comparison code as user data. The offline UI has no live scanner entry point. The separate Step 4 library implementation is outside this flow.
3. **Identity.** `correlate.rs` matches stable addresses within the same L2 segment. Routed observations need corroborating identity fields. Ambiguous matches remain distinct. `classify.rs` indexes observations, services and overrides, retaining a reason for each classification. The compressed prefix registry in `assets/oui.bin` supports offline attribution.
4. **Topology.** The switching code consumes the register in `domain.rs` and preserves port evidence and conflicts. The adapter in `topology/offline.rs` translates the result to review links. FDB visibility is distinct from confirmed adjacency. L3 groups addresses by prefix and gateway. The layered and manual layouts change presentation only.
5. **History.** `diff.rs` tracks additions, field changes and unchecked addresses. A disappearance requires a complete review covering the previous address. `baseline.rs` compares a review with selected expectations. Saving an accepted deviation requires a note and appends a version. The database checks the previous version within the transaction to guard against concurrent edits.
6. **Output.** `reports/offline.rs` produces one report model for PDF, semicolon-delimited UTF-8 CSV and JSON. `pdf.rs`, `pages.rs` and `typeface.rs` handle pagination, glyph metrics and font embedding without a printer. Exports of filtered hosts use the current selection.

## Persistence and migration

`store.rs` owns the local SQLite schema (version 3). Only explicit creation initializes a database. Writes to a read-only project fail with a message. Review and host updates commit together, including batches of 500 records. DEMO stays in memory. Project files and exported reports can reveal device identities and network structure.

`store/reader.rs` opens closed 1.x projects in read-only mode with bounds on file size, decompression and query time. `store/legacy.rs` converts supported observations into a separate project. Encrypted projects require the archived app. Three synthetic files in `fixtures/legacy` exercise valid, inconsistent and encrypted input from the old writer. The 1.x editor and writer are absent.

## Verification

Run the locked tests, Clippy, release build and packaging checks in [BUILD.md](BUILD.md). The suite includes the 1.x switching scenarios, read-only and transactional failures, malformed inputs, synthetic comparisons, reports, baseline revisions and headless GUI checks. The two renderer-specific license archives under `assets/legal` are generated from the locked dependency graph and reviewed assets. `scripts/Test-Binary.ps1` checks the native link map and executable imports, tests both verification modes and compares extracted files with independently generated disclosures.

No live OT acceptance, end-to-end network timing or device discovery is demonstrated by the file-based tests. The original implementation and its documentation remain available in the [1.x archive](https://github.com/dYoxNow/Nexora/tree/v1.0.0-rc.1-archive).
