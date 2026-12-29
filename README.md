# Bridge App

Bridge App is a local Python/Kivy application for Android and Windows with an embedded MCP server. It uses no cloud service and no paid API. The UI binds only to a Tailscale IPv4 address in `100.64.0.0/10`; the UI rejects public, loopback, LAN, or non-Tailscale bind and allowlist values.

## Security model

- TCP binding is restricted to the Tailscale IP.
- Every request requires both an allowed client IP/CIDR and a secret bearer token.
- The token is entered in the UI, kept only in memory, cleared on Stop, and never logged or written to disk.
- Execution, file writes, screenshots, clipboard writes, and device control require UI confirmation.
- Dangerous commands require a second, separate warning confirmation.
- Sensitive filenames, private keys, common API-key formats, and possible secret content are refused.
- File tools are restricted to configured application roots and have size limits.
- Existing files are backed up before replacement.
- Audit entries redact tokens and possible secrets. HTTP query strings are not logged.

## Project layout

- `bridge_app/server.py`: HTTP, streamable HTTP, and legacy SSE transport.
- `bridge_app/mcp.py`: JSON-RPC initialize, ping, tools/list, and tools/call.
- `bridge_app/tools.py`: common tools and safety checks.
- `bridge_app/platform_tools.py`: Windows and Android tools.
- `bridge_app/app.py`: Kivy UI, status, logs, and confirmation dialogs.
- `tests/`: unit and transport tests.
- `scripts/smoke_test.py`: loopback MCP smoke test.
- `scripts/package_source.py`: rebuilds `dist/bridge-app-source.zip`.
- `buildozer.spec`: Android build configuration.
- `windows/build.ps1`: Windows executable build script.

## Windows build and run

1. Install 64-bit Python 3.11 or 3.12 from python.org and enable Add Python to PATH.
2. Install and connect Tailscale. Verify with `tailscale ip -4`.
3. Open PowerShell in the repository root.
4. Create and activate a virtual environment:

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
```

5. Install dependencies:

```powershell
python -m pip install -r requirements.txt
```

6. Run the tests:

```powershell
python -m unittest discover -s tests -v
```

7. Run the app:

```powershell
python main.py
```

8. Build `dist/BridgeApp.exe`:

```powershell
powershell -ExecutionPolicy Bypass -File windows\build.ps1
```

The executable is unsigned. Sign it yourself if you need a trusted publisher identity; no signing key is included.

## Android build and run

1. Install JDK 17 and Android SDK command-line tools.
2. Set `ANDROID_HOME` to the SDK directory and add `platform-tools` and `cmdline-tools` to PATH.
3. Accept SDK licenses:

```bash
sdkmanager --licenses
```

4. Install Buildozer in a Python 3.11 virtual environment:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install buildozer cython
```

5. Connect Tailscale on the Android device and build:

```bash
buildozer android debug
```

6. Install the generated APK from `bin/`:

```bash
adb install -r bin/*.apk
```

Android device-control tools use system commands such as `input`, `screencap`, `monkey`, and `dumpsys`. Device and SELinux policies may deny these commands to a normal app. The app fails closed and returns an error; it does not attempt privilege escalation. Rooted devices or a native permission helper may be required for those specific tools.

## MCP endpoints

- `POST /mcp`: streamable HTTP JSON-RPC endpoint.
- `GET /sse`: legacy SSE endpoint.
- `POST /message?sessionId=...`: legacy SSE message endpoint.

Use `X-Bridge-Token: <token>` or `Authorization: Bearer <token>`. Legacy SSE clients that cannot set headers may use the `token` query parameter; query strings are not written to the audit log.

Supported methods: `initialize`, `ping`, `tools/list`, `tools/call`, and notifications.

## Tools

Common: `exec`, `file_list`, `file_read`, `file_write`, `screenshot`, `screen_info`.

Windows: `list_processes`, `open_app`, `clipboard_read`, `clipboard_write`.

Android: `tap`, `swipe`, `key`, `text_input`, `notifications`, `open_app`.

## Logs and files

The audit log is stored in the application data directory as `bridge.log`. File tools can access the app data `files` directory, `Documents/BridgeApp` on Windows, and the app-specific external files directory on Android when available.

## Test

Run the loopback smoke test from the repository root:

```bash
python3 scripts/smoke_test.py
```

It prints HTTP results for `initialize`, `tools/list`, and `tools/call: screen_info`, then prints `SMOKE TEST PASSED`.

Rebuild the source archive:

```bash
python3 scripts/package_source.py
```

## Stop and uninstall

Press Stop in the app and close it. No background service, startup entry, firewall rule, or persistence mechanism is created. To uninstall, remove the app or delete `BridgeApp.exe` and its app data. On Android, uninstall the app and optionally clear its app data. Tailscale can be disconnected or uninstalled separately.
