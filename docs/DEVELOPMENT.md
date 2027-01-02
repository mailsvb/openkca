# Development

[← Back to README](../README.md)

## Build

Requires Go 1.27 or later (the toolchain is downloaded automatically by older
`go` commands). No C compiler is needed:

```sh
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(cat VERSION)" -o openkca ./cmd/openkca
```

The container image also sets the configuration file in the volume, so that
`openkca setup` finds it without `--config`:

```sh
-X github.com/mailsvb/openkca/internal/config.packagedPath=/var/lib/openkca/config.yaml
```

## Desktop app

`cmd/openkca-desktop` is the app for Windows and macOS: a window of its own
with the same pages as the server, but without a login. It is not part of a
release yet.

On a Mac (macOS 14 or later, with `xcode-select --install`):

```sh
packaging/desktop/macos.sh && open OpenKCA.app
```

For Windows, from any system:

```sh
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -tags production -trimpath \
  -ldflags "-s -w -H windowsgui -X main.version=$(cat VERSION)" -o OpenKCA.exe ./cmd/openkca-desktop
```

Both are also artifacts of every run of the Test workflow.

| | Server (`cmd/openkca`) | Desktop app |
|---|---|---|
| Runs on | Linux, in the container | Windows, macOS |
| Login | accounts, passkeys | none |
| Ends by itself | login and open databases, after a while | nothing, until the app is closed |
| Databases open with | password, backup code, security key, passkey | password, backup code |
| Connectors, CRL and OCSP server | yes | no |
| Import | copies the file | copies the file, or opens it read-only |
| Settings | `config.yaml` | none |
| Folder | next to `config.yaml` | `~/Library/Application Support/OpenKCA`, `%LOCALAPPDATA%\OpenKCA`, with the databases in `data` |

How it works:

- `internal/desktop` starts the web server on a port of `127.0.0.1` and hands
  the window an address that works once. Only the window gets a session;
  everybody else gets an error, and so does a request for another host name.
- `web.Config.Desktop` turns off what only a server has (`serverRoutes`).
  In templates, `{{if desktop}}` tells the two apart, and a message key with
  the ending `.desktop` replaces the one without it.
- A window has no downloads. An answer that is a file is saved with the
  system's dialog instead (`web.saveWriter`).
- With "Import database" off, the import page opens a file read-only:
  `store.Read` keeps it in memory, where it is also upgraded or converted,
  and nothing of it gets to the disk. `internal/web/readonly.go` lists what
  such a database still has. A new route is refused until it is listed there,
  and `TestReadOnly` walks through the pages and finds links and forms that
  would be refused.
- The window comes from [Wails](https://wails.io) and shows its pages with
  WebKit on macOS and WebView2 on Windows.

`go test -tags production ./cmd/openkca-desktop` opens the real window for a
few seconds and goes through the app. The Test workflow does so on both
systems.

## Versions and releases

`VERSION` holds the current version (semantic versioning, `X.Y.Z`).

- Builds run only manually: `.github/workflows/build.yml` (Actions → Build →
  Run workflow, on `main`) makes an official release. Enter a version
  `X.Y.Z` to build exactly that version, or leave it empty to increase the
  fix number of `VERSION` by one. The release is
  tested, built, tagged `v<version>` and published as a GitHub release with
  the executables (Linux amd64 and arm64, Windows amd64, macOS arm64) and
  their SHA-256 checksums; `VERSION` on `main` is then set to the released
  version.
- After a release, the container image `ghcr.io/mailsvb/openkca` is
  built from the `Dockerfile` for linux/amd64 and arm64 and pushed with the
  tags `<version>`, `<major>.<minor>` and `latest`, an SBOM and a signed
  build provenance attestation. The Go version is the `toolchain` line of
  `go.mod` (the Dockerfile's `GO_VERSION` default is used by the test
  workflow, so keep it in step). A new GHCR package is private: make it
  public once under the package's settings.
- `.github/workflows/test.yml` checks formatting and runs `go vet` and
  `go test -race` on every push to `main`, and builds the container image,
  runs its binary and waits for its health check. It tests the
  [desktop app](#desktop-app) on Windows and macOS and measures the
  [test coverage](#test-coverage).

The image holds only the static binary, an empty `/tmp`, the data volume
`/var/lib/openkca` (owned by 1000:1000) and the licenses. `.dockerignore`
lets only `go.mod`, `go.sum`, `cmd/`, `internal/` (without tests) and the
licenses into the build. Build it locally with BuildKit (`docker buildx`):

```sh
docker build --build-arg VERSION=$(cat VERSION) -t openkca .
```

Up to 0.27.1 there were also rpm packages and a Windows MSI. Their repository
on GitHub Pages (`https://mailsvb.github.io/openkca/`) still offers the last
versions; nothing updates it any more.

## Private keys

Private keys are reached through key providers (`internal/keyprovider`). A
provider holds keys and signs with them. The only one so far is the database
itself (`internal/store/dbkeys.go`), whose keys are sealed with its data key
or with a password of their own. The interface leaves room for others that
keep keys outside of it, such as in an HSM.

- A provider must implement `Provider` (sign). `Generator`, `Importer` and
  `Exporter` are optional; keys of a provider that is no `Exporter` never
  leave it.
- Code that signs X.509 objects calls `Handle.unlock` and gets a
  `crypto.Signer`. Its Go type says nothing about the key: `internal/pki`
  picks the algorithm by the public key.
- Exports, SSH and OpenPGP keys and passwords for single keys need the key
  itself: `Handle.keyDER` and `Handle.rawKey`. They work only for keys of an
  `Exporter`.
- Ask a `db.Key` what can be done with it: `Usable`, `Exportable` and
  `Unattended` (automatic CRLs, OCSP responders and connectors).
- Providers are not called to generate or import a key inside a database
  transaction, which must not wait for them.

OCSP responder keys, ACME binding keys and the audit log's key are always
sealed in the database and do not go through a provider.

`TestExternalKeys` runs a CA hierarchy with a provider that keeps its keys to
itself.

## Translations

The UI is English, but no template contains literal text: every string comes
from `internal/i18n/locales/en.json` (plural forms supported). To add a
language, copy `en.json` to e.g. `de.json` and translate the values; the
browser's `Accept-Language` selects it, falling back to English. A test fails
the build on untranslated text in a template or a missing message key.

## Testing

```sh
go test -race ./...
```

Some tests compare against the `openssl`, `ssh-keygen`, `puttygen`
(`putty-tools` on Debian and Ubuntu) and `gpg` command lines and are
skipped where those are missing. The OpenPGP tests have gpg import
OpenKCA's keys, encrypt to them, verify their signatures and import their
revocation certificates, and read keys gpg generated in each export form.

The tests of the command line start the server in the test's own process, type
into a pseudo terminal. Those that need file permissions are skipped for
root.

### Test coverage

After every push to `main`, the Test workflow measures which statements the
tests run:

- **The badge in the README** opens the
  [report](https://github.com/mailsvb/openkca/tree/coverage): the total, its
  history, all packages, and the files with the most statements no test runs.
- **The page of each test run** shows the same tables. Under *Artifacts* it
  has `coverage.html`, which marks every line (kept for 90 days).

The report is information only: a lower number does not fail the run. A
statement counts as covered whichever package's test runs it. The tests run on
Linux, so the little code only for other systems is not in the number.

`packaging/coverage` writes the report. It is kept on the `coverage` branch, which
has no sources and is not meant to be merged; `history.csv` there holds all
measurements. To measure on your own computer:

```sh
packages=$(go list ./cmd/... ./internal/... | grep -v '/acmetest$' | paste -sd, -)
go test -coverpkg="$packages" -coverprofile=cover.out ./cmd/... ./internal/...
go tool cover -html=cover.out
```

### Test databases

`testdata/xdb/` holds `.xdb` databases for the import, generated and
crafted variants (old password hashes, a legacy 3DES key, a key with its own
password, schema 8 and 9, a pre-2.0 file); the tests import them into
OpenKCA databases. Regenerate them with `testdata/gen/gen-fixtures.sh` (needs
`xca`, `openssl`, `sqlite3`, `perl`).
`testdata/gen/check-export-with-xca.sh` exports a hierarchy in every format
and lets the `xca` command line import each file, except OpenKCA's own SSH
and OpenPGP formats.

## Licenses

OpenKCA is under the BSD 3-Clause License (`LICENSE`).
`THIRD_PARTY_LICENSES` holds the notices and licenses of third-party
software such as [htmx](https://htmx.org), the
[Inter](https://github.com/rsms/inter) font, the RC2 cipher, Go and all Go
modules. The archives and the container image contain both files.

After changing a dependency or the Go version, write it anew; a test fails
while it is out of date:

```sh
go run ./packaging/licenses
```

Code or files copied from elsewhere go into the `bundled` list of
`packaging/licenses/main.go`. New dependencies need a license that allows
distribution under these terms, such as BSD, MIT, ISC or Apache 2.0, not
the GPL.
