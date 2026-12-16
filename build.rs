//! Windows PE resources and optional portable linkage. All build-time tools and
//! packages are supplied by the builder. This script never downloads anything.
#![forbid(unsafe_code)]
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};
#[path = "native/mark.rs"]
mod mark;
fn u16le(v: &mut Vec<u8>, n: usize) {
    v.extend(u16::try_from(n).expect("u16 size").to_le_bytes())
}
fn u32le(v: &mut Vec<u8>, n: usize) {
    v.extend(u32::try_from(n).expect("u32 size").to_le_bytes())
}
fn icon() -> Vec<u8> {
    let widths = [16usize, 20, 24, 32, 40, 48, 64, 96, 128, 256];
    let mut ico = vec![0, 0, 1, 0];
    u16le(&mut ico, widths.len());
    let mut data = Vec::new();
    for w in widths {
        let pitch = w.div_ceil(32) * 4;
        let size = w * (w * 4 + pitch);
        ico.extend([w as u8, w as u8, 0, 0]);
        u16le(&mut ico, 1);
        u16le(&mut ico, 32);
        u32le(&mut ico, size + 40);
        u32le(&mut ico, 6 + 16 * widths.len() + data.len());
        u32le(&mut data, 40);
        u32le(&mut data, w);
        u32le(&mut data, w * 2);
        u16le(&mut data, 1);
        u16le(&mut data, 32);
        u32le(&mut data, 0);
        u32le(&mut data, size);
        data.extend([0u8; 16]);
        let rgba = mark::rgba(w);
        let mut mask = vec![0u8; pitch * w];
        for (i, row) in rgba.chunks_exact(4 * w).rev().enumerate() {
            for (j, p) in row.as_chunks::<4>().0.iter().enumerate() {
                data.extend([p[2], p[1], p[0], p[3]]);
                if p[3] == 0 {
                    mask[i * pitch + j / 8] |= 128 >> (j % 8)
                }
            }
        }
        data.extend(mask);
    }
    ico.extend(data);
    ico
}
fn checked(cmd: &mut Command) {
    let out = cmd
        .output()
        .unwrap_or_else(|e| panic!("Cannot start {:?}: {e}", cmd.get_program()));
    assert!(
        out.status.success(),
        "{:?} {}\n{}",
        cmd.get_program(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
fn link(v: impl std::fmt::Display) {
    println!("cargo::rustc-link-arg-bin=Nexora={v}")
}
fn resources(out: &Path, root: Option<&Path>) {
    let rc = include_str!("native/app.rc").replace("@VERSION@", env!("CARGO_PKG_VERSION"));
    fs::write(out.join("app.rc"), rc).unwrap();
    fs::write(
        out.join("app.manifest"),
        include_bytes!("native/app.manifest"),
    )
    .unwrap();
    fs::write(out.join("app.ico"), icon()).unwrap();
    let compiler = root.map_or_else(
        || PathBuf::from("rc.exe"),
        |base| base.join("bin/llvm-rc.exe"),
    );
    checked(
        Command::new(compiler)
            .current_dir(out)
            .args(["/nologo", "/fo", "app.res", "app.rc"]),
    );
    link(out.join("app.res").display());
    link("/MANIFEST:NO");
}
fn portable(out: &Path, root: &Path) {
    assert_eq!(env::var("TARGET").unwrap(), "x86_64-pc-windows-msvc");
    assert!(
        !env::var("CARGO_CFG_TARGET_FEATURE")
            .unwrap_or_default()
            .split(',')
            .any(|f| f == "crt-static"),
        "Use scripts/Build.ps1 for the portable MSVC link configuration"
    );
    assert!(
        env::var("CC_x86_64_pc_windows_msvc")
            .is_ok_and(|s| s.ends_with("x86_64-w64-mingw32-clang.exe"))
    );
    let object = out.join("runtime.obj");
    checked(
        Command::new(root.join("bin/clang.exe"))
            .args([
                "--target=x86_64-pc-windows-msvc",
                "-fno-exceptions",
                "-fno-rtti",
                "-O2",
                "-ffunction-sections",
                "-fdata-sections",
                "-nostdinc",
                "-c",
                "native/runtime.cpp",
                "-o",
            ])
            .arg(&object),
    );
    let um = PathBuf::from(env::var_os("NEXORA_SDK_UM").expect("Windows SDK import directory"));
    assert!(um.join("kernel32.lib").is_file() && um.join("iphlpapi.lib").is_file());
    let lib = root.join("x86_64-w64-mingw32/lib");
    link(format!("/libpath:{}", um.display()));
    link(format!("/libpath:{}", lib.display()));
    link(object.display());
    // Request the MinGW startup convention for .ctors and .dtors. The target,
    // type descriptors, unwind ABI, Rust libraries and PE linker mode stay MSVC.
    // The x86-64 LLVM helper ___chkstk_ms probes stack pages with the same ABI.
    for arg in [
        "/lldmingw",
        "/entry:mainCRTStartup",
        "/alternatename:__chkstk=___chkstk_ms",
        "/NODEFAULTLIB:msvcrt",
        "/NODEFAULTLIB:libcmt",
        "/NODEFAULTLIB:libucrt",
        "/NODEFAULTLIB:libvcruntime",
        "/NODEFAULTLIB:vcruntime",
        "/NODEFAULTLIB:ucrt",
        "/include:_tls_used",
        "/Brepro",
        "/nxcompat",
        "/dynamicbase",
        "/highentropyva",
        "/opt:ref",
        "/opt:icf",
    ] {
        link(arg)
    }
    link(format!("/map:{}", out.join("Nexora.link.map").display()));
    for file in ["crt2.o", "crtbegin.o", "libmingw32.a"] {
        link(lib.join(file).display())
    }
    link(
        root.join("lib/clang/23/lib/windows/libclang_rt.builtins-x86_64.a")
            .display(),
    );
    for file in ["libmoldname.a", "libmingwex.a", "libucrt.a", "crtend.o"] {
        link(lib.join(file).display())
    }
}
fn main() {
    assert!(
        env::var_os("CARGO_FEATURE_GLOW").is_some() ^ env::var_os("CARGO_FEATURE_DX12").is_some(),
        "Select one graphics backend, glow or dx12. Use --no-default-features --features dx12 to build D3D12."
    );
    for file in [
        "build.rs",
        "native/app.rc",
        "native/app.manifest",
        "native/runtime.cpp",
        "native/mark.rs",
    ] {
        println!("cargo::rerun-if-changed={file}")
    }
    for name in [
        "NEXORA_LLVM_MINGW",
        "NEXORA_SDK_UM",
        "CC_x86_64_pc_windows_msvc",
    ] {
        println!("cargo::rerun-if-env-changed={name}")
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let root = env::var_os("NEXORA_LLVM_MINGW").map(PathBuf::from);
    resources(&out, root.as_deref());
    if let Some(base) = root {
        portable(&out, &base)
    }
}
