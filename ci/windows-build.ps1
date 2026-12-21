# A clean Windows install may not have the Visual C++ redistributable.
# Link the runtime into the two release binaries, leaving build tools alone.
$ErrorActionPreference = 'Stop'
$target = 'x86_64-pc-windows-msvc'
$oldFlags = $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS
try {
    $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS = '-C target-feature=+crt-static'
    cargo build --release --locked --target $target -p nixmount -p nixmount-image
    if ($LASTEXITCODE) { throw 'Windows release build failed' }
} finally {
    $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS = $oldFlags
}
