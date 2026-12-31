# Packaging the desktop app for Windows

`scripts/package-windows.ps1` builds the release program and an installer from it. The installer
is **not signed** yet, and the script sends nothing anywhere. For macOS see
[packaging.md](packaging.md).

## Build

```powershell
powershell -ExecutionPolicy Bypass -File scripts\package-windows.ps1
```

It needs:

- `cargo` with the `x86_64-pc-windows-msvc` toolchain, the Visual Studio C++ Build Tools and the
  Windows SDK (its resource compiler puts the icon and the version details into the program)
- Inno Setup 6: `winget install --id JRSoftware.InnoSetup --scope user`

The result is `dist\Keedex-<version>-x64-setup.exe` (`dist` is git-ignored). The script prints its
size and SHA-256. The version is the crate's (`[workspace.package]` in `Cargo.toml`).

## What the installer does

`crates/desktop/packaging/windows/Keedex.iss` describes it.

- It installs for the current user, in `%LOCALAPPDATA%\Programs\Keedex`, with no administrator
  rights. Windows 10 or later, 64-bit.
- It adds a Start menu entry, a desktop shortcut if asked for, and an entry in the list of
  installed apps.
- Keedex becomes one of the programs that "Open with" offers for a `.kdbx` file. The program that
  opens them now stays the default.
- A newer installer updates the installed version. A running Keedex is asked to close first, as by
  its close button. The uninstaller asks the person to close it.
- Settings, the list of recent databases and kept drafts (`%APPDATA%\Keedex`) are never touched, by
  an update or by an uninstall.

Never change the `AppId` in the script: it is how an update finds the installed version.

## The program

- The C runtime is linked in (`.cargo/config.toml`), so the Visual C++ Redistributable is not
  needed. A `RUSTFLAGS` environment variable would replace that setting; the script refuses to run
  with one, and checks the result.
- The icon, `crates/desktop/packaging/windows/Keedex.ico`, is committed. After a change of
  `site/favicon.svg` draw it again:

  ```powershell
  cargo run -p keedex-desktop --example render_icon -- site/favicon.svg crates/desktop/packaging/windows/Keedex.ico
  ```

## Before a public release

The program, the installer and the uninstaller should be signed: without a signature Windows warns
about a downloaded installer from an unknown publisher.
