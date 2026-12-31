# Whisper

Whisper forwards TCP and UDP traffic from a TUN device over the [Wisp protocol](https://github.com/MercuryWorkshop/wisp-protocol). It uses Wisp v1 by default. To use Wisp v2, choose a server that advertises the UDP extension.

## Windows 11 on ARM64 and x64

1. Download [Wintun](https://www.wintun.net/). Use `bin/arm64/wintun.dll` from the ZIP for ARM64 or `bin/amd64/wintun.dll` for x64. Wintun creates the adapter when Whisper connects. You don't need a separate driver installer.
2. Use stable Rust 1.95 or later and the Visual Studio C++ build tools for your architecture. For a native ARM64 build, use the `aarch64-pc-windows-msvc` Rust toolchain. Run:

   ```powershell
   cargo build --locked --features gui --bins
   ```

3. Copy `wintun.dll` beside the executables in `target\debug\`. If you build with `--release`, copy the DLL to `target\release\` instead.
4. Open `whisper-gui.exe`. Approve the Windows prompt if it appears, then enter the Wisp server URL and click **Connect**. The CLI also asks for approval if needed and runs in a separate administrator console after approval. If you start it from an administrator terminal, it stays in that terminal. Help and version commands do not ask for approval.

On Windows, Whisper sends default IPv4 traffic through Wintun. It keeps traffic to the Wisp server on its original route. More specific IPv4 routes and all IPv6 routes stay in place. The adapter uses `1.1.1.1` for DNS by default. Change it in **TUN settings** or with `--dns`. Configure routing and DNS yourself if you use `--no-auto-route` or connect through Cloudflare Access with `--cf`.

## CLI and desktop app

```sh
cargo run --locked -- --url wss://example.org/wisp/
cargo run --locked --features gui --bin whisper-gui
```

On Linux and macOS, you need permission to create a TUN device. Configure routes and DNS yourself. Keep the Wisp server IP outside the tunnel. Run `whisper --help` to see the adapter settings. You don't need the `gui` feature to build the CLI.

The TUN MTU defaults to 1,500 bytes. Change it with `--mtu` or in the desktop app's **TUN settings**.

Whisper opens 5 Wisp connections by default and randomly load balances new TCP streams and UDP flows across them to reduce head-of-line blocking. Change the connection count with `--connections` or **Connections** in the desktop app. Dropped connections and transient session errors automatically reconnect with exponential backoff. `TCP_NODELAY` and WebSocket keepalive pings (every 25 seconds) are enabled by default and can be adjusted in **Advanced** or with `--no-tcp-nodelay`, `--no-ws-ping`, and `--ws-ping-interval`.

Whisper uses native TLS by default. To use Rustls, build with `--no-default-features --features rustls`. Add `gui` to the feature list if you want the desktop app.

The desktop and Android apps automatically remember your last-used connection settings across launches.

## Android

Whisper runs the same `eframe`/`egui` UI on Android using a minimal Rust-centric build via [`cargo-apk2`](https://github.com/mzdk100/cargo-apk2) (no Android Studio or Gradle required) and a small Java `VpnService` wrapper in `android/java/`.

1. Install the Rust Android target and `cargo-apk2`:
   ```sh
   rustup target add aarch64-linux-android
   cargo install cargo-apk2
   ```
2. Install only the minimal Android Command-Line Tools (not Android Studio) with `platforms;android-35`, `build-tools;35.0.0`, and `ndk` (set `ANDROID_HOME` and `ANDROID_NDK_ROOT`), plus a JDK (`javac`).
3. Build (and optionally install/run over `adb`) the APK using Rustls:
   ```sh
   cargo apk2 build --no-default-features --features android --lib --release
   ```

## Override the server IP

Keep the server hostname in the Wisp URL. In the desktop app, enable **Override server IP** and enter **Connect IP**. In the CLI, use `--connect-ip`. For example:

```powershell
.\whisper.exe --url 'ws://wisp.example:8080/wisp/' --connect-ip 203.0.113.10
```

Whisper connects to `203.0.113.10` on port 8080 and sends `Host: wisp.example:8080`. The override applies only to the Wisp connection. It works like a hosts-file entry without changing system DNS. With a `wss://` URL, Whisper still checks the TLS certificate against the hostname in the URL.

If you need a Host header that differs from the URL, use `--http-host` with `--connect-ip` and a plain `ws://` or `http://` URL.

## License

Whisper uses the [GNU GPL-3.0-or-later license](https://www.gnu.org/licenses/gpl-3.0.html).

## Contributing

Write tests for your changes and run them before opening a pull request.
