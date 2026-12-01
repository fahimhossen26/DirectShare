# DirectShare

A small, read-only file sharing app for Windows. Choose one file, confirm sharing, and copy a temporary public HTTPS download link. The receiver needs only a browser. No cloud storage or Cloudflare required. Bytes are streamed on demand from the selected file, via localhost.run (a third-party reverse SSH tunnel, which can see plaintext HTTP at its HTTPS termination point).

**Preview 0.1.0:** local HTTP tests are included. Live provider connectivity, the Windows GUI, and the packaged executable require verification on Windows. This is not a production service or a guaranteed high-speed/CAPTCHA-free provider.

## Use

1. Run `DirectShare.exe` from the GitHub Actions Windows artifact (after building it).
2. Select & share, choose a file, confirm, and copy the generated link when the app verifies it.
3. Share the URL only with intended recipients. Stop sharing or close the app to revoke access.

No recipient upload or directory browsing. Only one file per session. Links expire after one hour or on stop; free provider links may rotate sooner. A random 192-bit token acts as a bearer secret, not identity-based access. Do not share sensitive or private files. Keep the original file unchanged. Concurrent requests limited to 16; a full HTTP 200 response counts as one transfer, not a verified completed client download. Range requests support resume but are not counted as complete transfers. No disk copy or compression. Actual transfer speed is limited by the host upload, receiver download and shared provider bandwidth. The provider may impose restrictions or downtime. No CAPTCHA in this app; provider behavior not guaranteed.

## Build (maintainers only)

Windows with Python 3.12:

```powershell
python -m pip install -r requirements-build.txt
python -m unittest -v
python -m PyInstaller --clean --noconfirm --onefile --windowed --name DirectShare --collect-all paramiko directshare.py
```

The resulting `dist/DirectShare.exe` bundles Python and the SSH library. End users do not need Python, SSH, or other extra installations. Unsigned executables may trigger Windows SmartScreen; do not bypass a warning for software you do not trust. Signing is not included.

## GitHub Actions

Push the source to a repository using a `main` branch. The included Windows workflow runs unit tests and builds a single executable, then publishes the EXE plus SHA-256 checksum as a workflow artifact (not a GitHub Release). To run manually, open Actions → Build Windows EXE → Run workflow. Download the artifact after the job succeeds.

## Security and networking

The local listener binds to loopback only, uses a random path for the selected file, denies uploads and listings, forces attachment downloads, checks file identity, and expires the share. No router changes needed. The SSH client pins the provider's published host-key fingerprints; if they change, verify against the official documentation and update the source rather than bypassing verification. Provider compatibility has not been live-tested. The provider requires outbound TCP 22. No background service, telemetry, or persistent settings. The provider can see downloads and may log metadata.

Provider docs: https://localhost.run/docs/ ; host keys: https://localhost.run/docs/security ; free-tier limitations: https://localhost.run/docs/free-tier

See [CONTRIBUTORS.md](CONTRIBUTORS.md) for attribution.
