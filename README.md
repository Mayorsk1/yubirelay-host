# YubiRelay Host

[Русский](README.ru.md) · Windows 10 x64 · Rust · 0.1.9-rc.2

YubiRelay Host runs on the Windows computer that holds the physical YubiKey. The owner can see a registration or sign-in request, decline it or approve it in the host, and complete any Windows security prompts locally.

**[Download the stable Windows 10 x64 release](https://github.com/Mayorsk1/yubirelay-host/releases/tag/v0.1.9-rc.2)** · The tested build retains its original version number, `0.1.9-rc.2`.

This release fixes a response format issue that could cause `Chromium rejected the result` at sign-in. The host omits the optional `authenticatorAttachment` field when Windows does not report a transport. All 41 automated host tests passed.

Close the previous host. Run the installer or extract the portable ZIP into a separate folder and run `YubiRelayHost.exe` under the same Windows account. Both builds are unsigned.

![Orbit in English, waiting for the extension at a demonstration address](docs/host.png)

## Scope

This repository contains the native Windows application and its local Rust dependency in `crates/protocol`. That crate defines and validates the messages used by the host. You can build the application and run the included tests with this checkout alone.

Using it across computers requires a compatible relay, a browser client and a host activation code issued by the operator. The server, dashboard and browser extension are separate components. No public relay or activation code is supplied.

## Build on Windows

Use 64-bit Windows, stable Rust and Cargo. The GNU toolchain needs MinGW-w64 with `windres` on PATH. For MSVC, open a Visual Studio Developer PowerShell with the C++ build tools and Windows SDK so that `rc.exe` is available. The first build needs access to the Rust package registry unless the dependencies are already cached.

```powershell
cargo test --workspace --locked
cargo build --release --locked --bin yubirelay-host
```

The executable is `target\release\yubirelay-host.exe`. The tests exercise local code and Windows APIs, including DPAPI under the current user account. They do not verify registration or sign-in on a live service.

With `residentKey: "preferred"`, API 2 may create a credential that requires a username for sign-in. The host omits `credProps` when Windows cannot report it.

To preview the interface with sample data and no relay connection, use a debug build.

```powershell
cargo run --locked --bin yubirelay-host -- --ui-preview=wait
```

## Using the host

1. Obtain the relay address and the **host** code from a trusted operator. The public build has no compiled-in server address.
2. On first use, enter the address and code, then choose **Activate**. If asked to compare fingerprints, verify all groups on both devices before accepting.
3. Approve only requests you initiated and recognize. Cancel if the Windows prompt shows an unexpected service. Enter any PIN only in the local Windows security prompt.

Use the application only with services and accounts where you have permission. The public build uses a separate settings folder, `%LOCALAPPDATA%\YubiRelayHost`. It may retain the configured address and a Windows-protected device identity after exit. Disconnecting is separate from revoking the device.

See [SECURITY.md](SECURITY.md) for reporting guidance. This is an independent project by CyberSeller.

## License

Copyright 2026 CyberSeller. This project is distributed under the [Apache License, Version 2.0](LICENSE). Third-party dependencies retain their own licenses.
