# Building and verifying Nexora Portable on Windows

Run these commands in the repository root. The program itself needs no Rust environment. The checks described below use developer tools. They are separate from the files delivered to an operator.

## Toolchain used for the candidate

| Component | Configuration |
|---|---|
| Host and target | Windows x64, `x86_64-pc-windows-msvc`, Rust 1.100.1 stable, commit `20ddd01716a87c0fcf06ae4752d85a4abc15bcdf`. Install the target, Cargo, Rustfmt, Clippy, standard library and local license notices. |
| Microsoft tools | An x64 developer shell, MSVC 14.44.35207 toolset, Windows SDK 10.0.26100.0 headers and imports, SDK tools 10.0.26100.9457. `LIB` must include the SDK um/x64 folder. `mt.exe` reads manifests. Signing requires `signtool.exe`. Use a licensed installation. |
| Native compiler and startup | [LLVM-MinGW UCRT 20261215](https://github.com/mstorsjo/llvm-mingw/releases/tag/20261215), Windows x86_64 archive `llvm-mingw-20261215-ucrt-x86_64.zip`. SHA-256 `3a8a99a53ba23f48e8f9c41214e3170a97aeb1b0b7d9dd2eb4e2c514669a2797`. Keep the unmodified zip next to the extracted folder of the same name without the extension. |
| Scripts | PowerShell 7.4 or newer. Tested with PowerShell 7.7. `cargo-deny 0.22.3` and `cargo-audit 0.23.0` for dependency checks. |
| Independent checks | CPython 3.12 x64 and `validation/requirements-win.txt`. The validators read the output of the real application. Poppler `pdftoppm` is an additional reader when available. PDFium and pypdf are required for PDF comparisons. |

## Development

Use a clean source checkout including `assets/legal`, `native` and `licensing`. The Rust distribution must include `share/doc/rust/COPYRIGHT-library.html` and the rustup channel manifest in `lib/rustlib`. Prepare the locked Cargo registry on a developer machine before setting an offline build. Keep the developer environment and its caches out of the deliverable.

```powershell
rustc -Vv
cargo fetch --locked --target x86_64-pc-windows-msvc
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
cargo build --release --locked
cargo clippy --workspace --all-targets --no-default-features --features dx12 -- -D warnings
cargo test --workspace --locked --no-default-features --features dx12
cargo build --release --locked --no-default-features --features dx12
cargo deny check
cargo audit
```

The application selects exactly one graphics backend. Cargo's default is glow. The alternative uses wgpu with DX12 and the Windows FXC compiler. Combining the features is rejected. The checks in `deny.toml` resolve the union of both Windows dependency graphs.

The direct developer build uses a conventional Microsoft static runtime for testing. Do not copy that executable into a Portable package. The linker map of the comparison build contained Microsoft CRT objects. The dedicated script below builds the binary intended for distribution. It preserves Rust's MSVC target and unwind ABI, uses rust-lld and the C ABI for the C portions of ring and SQLite, embeds a Windows icon, manifest and version, and links specific MinGW-w64 runtime objects. See [runtime licensing](LICENCJE_PL.md). The source of the small ABI descriptor is `native/runtime.cpp`.

## Portable build

In the following example `$native` is the absolute directory holding the extracted LLVM-MinGW compiler. Set it to the local path. Each run needs a fresh output directory. The compilation cache may be reused across runs on the same trusted machine.

```powershell
$native = (Resolve-Path .tools/llvm-mingw-20261215-ucrt-x86_64).Path
$gl = ./scripts/Build.ps1 -LlvmRoot $native -Backend glow -VerifySources -Offline -Output .work/review-gl
$dx = ./scripts/Build.ps1 -LlvmRoot $native -Backend dx12 -VerifySources -Offline -Output .work/review-dx
$gl
$dx
```

The script checks the archive, the extracted compiler files and the crates for the selected target. It builds with a lockfile, strips debug sections through [llvm-strip](https://llvm.org/docs/CommandGuide/llvm-strip.html), then verifies the PE headers, imports, ASLR, NX, runtime object list, execution level, DPI and local paths. The executable runs isolated thread, unwinding and UTF-16 path checks. Its embedded SBOM and text files must match the independent output in `Legal`. The build directory contains private compiler and linker logs with absolute paths. Only the files explicitly listed by the packaging process belong in the distribution.

The application depends on [Windows API sets](https://learn.microsoft.com/en-us/windows/win32/apiindex/windows-apisets) including `api-ms-win-crt-private-l1-1-0.dll` for functions used by the MSVC ABI. The UCRT is supplied by [supported Windows systems](https://learn.microsoft.com/en-us/cpp/windows/universal-crt-deployment). The use of a private interface is a compatibility risk. Successful import resolution on one build of Windows is insufficient for release acceptance. Verify both clean Windows 10 and 11 targets including the graphics driver and actual dynamic library loads. Never copy libraries from the build machine to work around an import failure.

## Verification assets

Only after a review of a dependency change or a new Rust version, refresh the exact manifests for both renderers.

```powershell
./scripts/Collect-Licenses.ps1 -Backend glow -WriteAssets -VerifySources
./scripts/Collect-Licenses.ps1 -Backend dx12 -WriteAssets -VerifySources
```

Check new license texts and native object sources before committing. A new exporter must have matching manifest, executable and ZIP contents. An obsolete asset fails the portable build. The target SBOM contains Cargo build dependencies separately from ordinary libraries, plus resources and native libraries. The compiler link map and the target graph serve different purposes.

For independent verification in an isolated test environment, install the pinned reader wheels and the three [CycloneDX 1.6 schemas](https://github.com/CycloneDX/specification/tree/1.6/schema). The validator checks the schema digests and performs offline resolution.

```powershell
python -m venv .tools/readers
$python = (Resolve-Path .tools/readers/Scripts/python.exe).Path
& $python -m pip install --require-hashes --only-binary=:all: -r validation/requirements-win.txt
New-Item .tools/schemas -ItemType Directory -Force | Out-Null
foreach ($file in 'bom-1.6.schema.json','jsf-0.82.schema.json','spdx.schema.json') {
    Invoke-WebRequest "https://raw.githubusercontent.com/CycloneDX/specification/1.6/schema/$file" -OutFile ".tools/schemas/$file"
}
& $python validation/licenses.py .work/review-gl/Legal glow --exe-output .work/review-gl/Test/Embedded
& $python validation/licenses.py .work/review-dx/Legal dx12 --exe-output .work/review-dx/Test/Embedded
```

## Optional Authenticode

Signing is an explicit build choice. Use a current-user certificate with a private key protected by the certificate store or hardware. Supply `-SigningThumbprint` and an organization-approved HTTPS `-TimestampServer` to `Build.ps1`. The thumbprint identifies the certificate. [SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool) signs and timestamps with SHA-256, then verifies the signature. That step requires an online authorized build environment for the timestamp. Never put a private key or a password in the tree. Perform every final check on the resulting signed binary if signing is used. Signing an already tested EXE changes its file hash. The current candidate is unsigned.

## Isolating application tests

Use `scripts/Invoke-Nexora.ps1` with dot-sourcing to obtain `Invoke-Nexora`. This waits for the Windows GUI subsystem executable and passes each argument separately. Reserve a new local directory per run. UI recipes are trusted repository data. They exercise the real renderer and application but save settings and working files under the explicitly isolated test directory. Do not run recipes from other people on a workstation holding sensitive projects.

```powershell
. ./scripts/Invoke-Nexora.ps1
Invoke-Nexora -Executable $gl.Executable -Arguments '--verify-ui','validation/ui/licenses.json','--out','.work/check-licenses'
Invoke-Nexora -Executable $gl.Executable -Arguments '--verify-templates','--out','.work/check-templates' -TimeoutSeconds 900
& $python validation/editions.py .work/check-templates
& $python validation/tables.py .work/check-templates --demo
```

Review `result.json`, emitted documents, independent validations and screenshots. Test-only routing of a file picker, an interaction in a synthetic fixture and a real operating system permission dialog carry distinct evidentiary weight. Keep the separate passive workstation audit outside source control and all public packages.

## Portable acceptance and bundle

The release script expects a source-verified D3D12 build, the embedded notices extracted by the binary check, a fresh `--verify-templates` output folder, and the reviewed results in `validation/results`. Generate test material with the same final executable. Treat all directories as new local destinations and preserve the original outputs. The PowerShell wrappers require 7.4 or newer. The validators require CPython 3.12 with the dependencies in `validation/requirements-win.txt`. Keep Python assertions enabled.

```powershell
$release = (Resolve-Path .work/review-dx).Path
$exe = Join-Path $release 'Nexora.exe'
. ./scripts/Invoke-Nexora.ps1
Invoke-Nexora -Executable $exe -Arguments '--verify-templates','--out','.work/check-books' -TimeoutSeconds 900
& $python validation/editions.py .work/check-books --images
& $python validation/tables.py .work/check-books --demo
& $python validation/test_bundle.py
& ./scripts/Test-Standalone.ps1 -Executable $exe -Demo .work/check-books/DEMO-PV-05.nexora -Output .work/check-standalone -Python $python
& ./scripts/Test-Session.ps1 -Executable $exe -Output .work/check-session -Python $python
& ./scripts/Test-English.ps1 -Executable $exe -Output .work/check-en -Python $python
```

`Test-Standalone.ps1` creates a uniquely named temporary directory outside the repository. It denies file creation there only during the test, verifies the denial, runs the single executable with the Windows system path and restores the original directory permissions. It verifies an exported summary, an evidence matrix and a separate training audit across restarts. The `print` case of `Test-Session.ps1` is opt-in. It sends its DEMO page only to the local Microsoft Print to PDF queue after the application checks the driver and port. The print output can contain driver metadata. Keep it local.

The reviewed evidence belongs to the binary identified in each file. A newly built binary may have a different digest. The scripts reject mismatched checksums. Re-run the acceptance matrix, store its evidence under the new digest and update the reviewed summaries before packaging. The check of a different hash cannot be reused. Synthetic GUI receipts are collected by `validation/release.py`, rendered pages and aggregate checks by `validation/acceptance.py`, performance by `validation/performance.py` and long runs by `validation/endurance.py`. The current directory names for the acceptance scripts identify the local P62 trials. Use the same layout in an isolated work directory or point the individual validators at the new series. Use `validation/release.py --no-defaults --suite label=path` to choose a different set of GUI suites. Keep passive workstation runs separate.

After completing the evidence review, build and verify in a new directory

```powershell
$package = @{Build=$release; Demo='.work/check-books'; Output='dist'; Python=$python}
& ./scripts/Package.ps1 @package
& ./scripts/Package.ps1 @package -VerifyOnly
```

The script accepts an explicit list of files. It checks paths, local documentation links, known sensitive markers, embedded notices, license text hashes, the original report bytes and ZIP members. The outer `SHA256SUMS.txt` covers the ZIP and every loose file except the checksum list itself. The inner list covers only the extracted content and excludes the ZIP and its own checksum. Fixed member order and timestamps allow byte comparisons using the same zlib implementation and inputs. The package status records that validation is incomplete whenever this candidate script is used. It cannot grant production approval.
