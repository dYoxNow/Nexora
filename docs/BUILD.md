# Building and verifying Nexora Portable on Windows

Run these commands in the repository root. The program itself needs no Rust environment. The checks described below use developer tools. They are separate from the files delivered to an operator.

## Toolchain used for the candidate

| Component | Configuration |
|---|---|
| Host and target | Windows x64, `x86_64-pc-windows-msvc`, Rust 1.100.1 stable, commit `20ddd01716a87c0fcf06ae4752d85a4abc15bcdf`. Install the target, Cargo, Rustfmt, Clippy, standard library and local license notices. |
| Microsoft tools | An x64 developer shell, MSVC 14.44.35207 toolset, Windows SDK 10.0.26100.0 headers and imports, SDK tools 10.0.26100.9457. `LIB` must include the SDK um/x64 folder. `mt.exe` reads manifests. Signing requires `signtool.exe`. Use a licensed installation. |
| Native compiler and startup | [LLVM-MinGW UCRT 20261215](https://github.com/mstorsjo/llvm-mingw/releases/tag/20261215), Windows x86_64 archive `llvm-mingw-20261215-ucrt-x86_64.zip`. SHA-256 `3a8a99a53ba23f48e8f9c41214e3170a97aeb1b0b7d9dd2eb4e2c514669a2797`. Keep the unmodified zip next to the extracted folder of the same name without the extension. |
| Scripts | PowerShell 7.4 or newer. Tested with PowerShell 7.7. `cargo-deny 0.22.3` and `cargo-audit 0.23.0` for dependency checks. |

## Development

Use a clean source checkout including `assets/legal`, `native` and `licensing`. The Rust distribution must include `share/doc/rust/COPYRIGHT-library.html` and the rustup channel manifest in `lib/rustlib`. Prepare the locked Cargo registry on a developer machine before setting an offline build. Keep the developer environment and its caches out of the deliverable.

```powershell
rustc -Vv
cargo fetch --locked --target x86_64-pc-windows-msvc
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
cargo machete
cargo build --release --locked
cargo clippy --workspace --all-targets --no-default-features --features dx12 -- -D warnings
cargo test --workspace --locked --no-default-features --features dx12
cargo build --release --locked --no-default-features --features dx12
cargo deny check
cargo audit
```

The application selects exactly one graphics backend. Cargo's default is glow. The alternative uses wgpu with DX12 and the Windows FXC compiler. Combining the features is rejected. The checks in `deny.toml` resolve the union of both Windows dependency graphs.

The direct developer build uses a conventional Microsoft static runtime for testing. Do not copy that executable into a Portable package. The linker map of the comparison build contained Microsoft CRT objects. The dedicated script below builds the binary intended for distribution. It preserves Rust's MSVC target and unwind ABI, uses rust-lld and the C ABI for SQLite, embeds a Windows icon, manifest and version, and links specific MinGW-w64 runtime objects. See [runtime licensing](LICENCJE_PL.md). The source of the small ABI descriptor is `native/runtime.cpp`.

## Portable build

In the following example `$native` is the absolute directory holding the extracted LLVM-MinGW compiler. Set it to the local path. Each run needs a fresh output directory. The compilation cache may be reused across runs on the same trusted machine.

```powershell
$native = (Resolve-Path .tools/llvm-mingw-20261215-ucrt-x86_64).Path
$gl = ./scripts/Build.ps1 -LlvmRoot $native -Backend glow -VerifySources -Offline -Output .work/review-gl
$dx = ./scripts/Build.ps1 -LlvmRoot $native -Backend dx12 -VerifySources -Offline -Output .work/review-dx
$gl
$dx
```

The script checks the archive, the extracted compiler files and the crates for the selected target. It builds with a lockfile, strips debug sections through [llvm-strip](https://llvm.org/docs/CommandGuide/llvm-strip.html), then verifies the PE headers, imports, ASLR, NX, runtime object list, execution level, DPI and local paths. The executable imports IP Helper and Winsock for the active scanner and no other network libraries. The validator checks the named MinGW runtime components, ABI descriptor, stack probe and a single SQLite object. The executable runs isolated thread, unwinding and UTF-16 path checks. Its embedded SBOM and text files must match the independent output in `Legal`. The build directory contains private compiler and linker logs with absolute paths. Only the files explicitly listed by the packaging process belong in the distribution.

The application depends on [Windows API sets](https://learn.microsoft.com/en-us/windows/win32/apiindex/windows-apisets) including `api-ms-win-crt-private-l1-1-0.dll` for functions used by the MSVC ABI. The UCRT is supplied by [supported Windows systems](https://learn.microsoft.com/en-us/cpp/windows/universal-crt-deployment). The use of a private interface is a compatibility risk. Successful import resolution on one build of Windows is insufficient for release acceptance. Verify both clean Windows 10 and 11 targets including the graphics driver and actual dynamic library loads. Never copy libraries from the build machine to work around an import failure.

## Verification assets

Only after a review of a dependency change or a new Rust version, refresh the exact manifests for both renderers.

```powershell
./scripts/Collect-Licenses.ps1 -Backend glow -WriteAssets -VerifySources
./scripts/Collect-Licenses.ps1 -Backend dx12 -WriteAssets -VerifySources
```

Check new license texts and native object sources before committing. A new exporter must have matching manifest, executable and ZIP contents. An obsolete asset fails the portable build. The target SBOM contains Cargo build dependencies separately from ordinary libraries, plus resources and native libraries. The compiler link map and the target graph serve different purposes.

## Optional Authenticode

Signing is an explicit build choice. Use a current-user certificate with a private key protected by the certificate store or hardware. Supply `-SigningThumbprint` and an organization-approved HTTPS `-TimestampServer` to `Build.ps1`. The thumbprint identifies the certificate. [SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool) signs and timestamps with SHA-256, then verifies the signature. That step requires an online authorized build environment for the timestamp. Never put a private key or a password in the tree. Perform every final check on the resulting signed binary if signing is used. Signing an already tested EXE changes its file hash. The current 2.0.0 offline candidate is unsigned and retains the Windows prerelease flag.

## Package the portable build

Use the output directory from `Build.ps1`. Its `build.json` records the EXE, SBOM and notice digests and the license count. Choose a new output directory for each package. PowerShell 7.4 or newer is sufficient.

```powershell
./tests/package.ps1
./scripts/Package.ps1 -Build .work/review-dx -Output dist/review-dx
```

The output contains `Nexora.exe`, `Nexora-Portable.zip` and `SHA256SUMS.txt`. The script reads back the two SHA-256 entries and checks them against the files on disk. The ZIP contains the executable, `LICENSES/`, `THIRD_PARTY_NOTICES.txt`, `SBOM.cdx.json`, `README.md` and `docs/INSTRUKCJA_PL.md`.

The [P63 archive](https://github.com/dYoxNow/Nexora/tree/v1.0.0-rc.1-archive) preserves the original 1.x acceptance procedures, reports and tooling.
