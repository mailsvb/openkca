# Development

[← Back to README](../README.md)

## Build

Requires Go 1.27 or later (the toolchain is downloaded automatically by older
`go` commands). No C compiler is needed:

```sh
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(cat VERSION)" -o openkca ./cmd/openkca
```

A package build also sets the configuration file its service reads, so that
`openkca setup` finds it without `--config` (`$VAR` and `${VAR}` are
expanded at run time):

```sh
-X github.com/mailsvb/openkca/internal/config.packagedPath=/var/lib/openkca/config.yaml  # rpm
-X 'github.com/mailsvb/openkca/internal/config.packagedPath=${ProgramData}\OpenKCA\config.yaml'  # MSI
```

## Versions and releases

`VERSION` holds the current version (semantic versioning, `X.Y.Z`).

- Builds run only manually: `.github/workflows/build.yml` (Actions → Build →
  Run workflow, on `main`) makes an official release. Enter a version
  `X.Y.Z` to build exactly that version, or leave it empty to increase the
  fix number of `VERSION` by one. The release is
  tested, built, tagged `v<version>` and published as a GitHub release with
  the archives (Linux amd64 and arm64, Windows amd64, macOS arm64), the
  signed rpm packages, the Windows MSI and their SHA-256 checksums;
  `VERSION` on `main` is then set to the released version.
- After a release the rpm repository on GitHub Pages
  (`https://mailsvb.github.io/openkca/`) is rebuilt from the rpms of the
  five newest releases by `packaging/repo/build.sh`, with `repomd.xml`
  signed.
- After a release, the container image `ghcr.io/mailsvb/openkca` is also
  built from the `Dockerfile` for linux/amd64 and arm64 and pushed with the
  tags `<version>`, `<major>.<minor>` and `latest`, an SBOM and a signed
  build provenance attestation. The Go version is the `toolchain` line of
  `go.mod` (the Dockerfile's `GO_VERSION` default is used by the test
  workflow, so keep it in step). A new GHCR package is private: make it
  public once under the package's settings.

The image holds only the static binary, an empty `/tmp`, the data volume
`/var/lib/openkca` (owned by 1000:1000) and the licenses. `.dockerignore`
lets only `go.mod`, `go.sum`, `cmd/`, `internal/` (without tests) and the
licenses into the build. Build it locally with BuildKit (`docker buildx`):

```sh
docker build --build-arg VERSION=$(cat VERSION) -t openkca .
```

The rpm package is described by `packaging/linux/nfpm.yaml` (built with
[nfpm](https://nfpm.goreleaser.com)): the binary, the `openkca` systemd
service running as the `openkca` user and `/var/lib/openkca`. On the first
install the postinstall script writes no configuration: it starts the
service, which serves the first-start setup wizard, and points to the
wizard's address in the journal (an rpm scriptlet cannot ask questions).
An upgrade from 0.13.0 or earlier moves `/etc/openkca` and the databases
into place.

The Windows MSI is described by `packaging/windows/openkca.wxs` and
`ui.wxs` and built with [WiX](https://wixtoolset.org) v5 on a Windows
runner: `openkca.exe` in `C:\Program Files\OpenKCA`, run as the `OpenKCA`
service (LocalSystem) with its configuration and data in
`C:\ProgramData\OpenKCA`, which only SYSTEM and Administrators can open.
The first install asks for HTTPS, the TLS files, the ports and the server
password and runs `openkca setup` with them (a deferred custom action that
keeps its command line out of the log); upgrades skip the dialog and keep
the configuration. The MSI is not code-signed, so SmartScreen warns about
it. Build it on Windows with:

```sh
dotnet tool install --global wix --version 5.0.2
for ext in UI Util Firewall; do wix extension add --global WixToolset.$ext.wixext/5.0.2; done
wix build packaging/windows/openkca.wxs packaging/windows/ui.wxs -arch x64 \
  -d Version=$(cat VERSION) -d BinDir=<folder with openkca.exe> -d RepoDir=. \
  -ext WixToolset.UI.wixext -ext WixToolset.Util.wixext -ext WixToolset.Firewall.wixext \
  -o openkca.msi
```

Releases need two repository secrets, the same as go-fs's:
`PACKAGE_SIGNING_KEY`, the armored PGP private key
(`gpg --armor --export-secret-keys <key id>`), and
`PACKAGE_SIGNING_PASSPHRASE` if the key has one. GitHub Pages must be set to
deploy from GitHub Actions (Settings → Pages → Source).
- `.github/workflows/test.yml` checks formatting and runs `go vet` and
  `go test -race` on every push to `main`, and builds the container image,
  runs its binary and waits for its health check. It also measures the
  [test coverage](#test-coverage).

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
into a pseudo terminal and use a `systemctl` of their own, so they change
nothing on the computer. Those that need file permissions are skipped for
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
Linux, so code only for Windows, such as the service in
`cmd/openkca/service_windows.go`, is not in the number at all.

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
modules. The archives, the rpm, the MSI and the container image contain
both files.

After changing a dependency or the Go version, write it anew; a test fails
while it is out of date:

```sh
go run ./packaging/licenses
```

Code or files copied from elsewhere go into the `bundled` list of
`packaging/licenses/main.go`. New dependencies need a license that allows
distribution under these terms, such as BSD, MIT, ISC or Apache 2.0, not
the GPL.
