# OpenKCA

[![Test coverage](https://raw.githubusercontent.com/mailsvb/openkca/coverage/badge.svg)](https://github.com/mailsvb/openkca/tree/coverage)

**Your own certificate authority, in one binary.**

OpenKCA (Open Key and Certificate Authority) runs a complete
PKI from your browser: X.509 certificates, SSH keys and OpenPGP keys. It is a
single Go binary with no dependencies and no C compiler, serving HTTPS out of
the box. An existing `.xdb` database is imported on first login.

## Why OpenKCA

- **Pick a purpose, get a certificate.** Root CA, intermediate, TLS server,
  S/MIME, code signing, SSH or OpenPGP: sane defaults, live preview. The full
  editor is there when you need it.
- **Post-quantum ready.** ML-DSA, SLH-DSA, ML-KEM and composite keys sit next
  to RSA, ECDSA and EdDSA.
- **CA work on autopilot.** CRLs are signed and published over HTTP
  automatically, and a built-in OCSP responder answers for every CA.
- **Speaks every format.** PEM, DER, PKCS#7/8/12, OpenSSH, PuTTY, OpenPGP,
  JWK and more, both in and out.
- **Locked down.** Argon2id and AES-256-GCM encrypted databases that open
  with passwords, YubiKeys, passkeys or a one-time backup code, a trash can
  and a tamper-evident audit log.

## Get it

Grab a binary for Linux, Windows or macOS (Apple silicon) from the
[releases page](https://github.com/mailsvb/openkca/releases), the Windows
installer (`.msi`, runs OpenKCA as a service;
[details](docs/INSTALLATION.md#windows-msi)), or install the rpm on
openSUSE and SLES (Fedora and RHEL: see the
[package page](https://mailsvb.github.io/openkca/)):

```sh
sudo zypper addrepo https://mailsvb.github.io/openkca/rpm/openkca.repo
sudo zypper refresh && sudo zypper install openkca
sudo journalctl -u openkca | grep setup_token   # → https://<host>:9080/, enter the token
```

The service is configured in `/var/lib/openkca/config.yaml`
([details](docs/INSTALLATION.md#linux-rpm-package)).

Or run the container image, a minimal one built on `scratch`
([details](docs/INSTALLATION.md#container)):

```sh
docker run -d --name openkca -p 9080:9080 -p 9081:9081 -v openkca:/var/lib/openkca \
  --read-only --tmpfs /tmp --cap-drop ALL ghcr.io/mailsvb/openkca
docker logs openkca                     # → https://<host>:9080/, enter the token
```

## Run it

```sh
./openkca                # first start: prints a setup token → https://localhost:9080/
```

The first start has no configuration yet: OpenKCA serves a setup wizard
over HTTPS on port 9080 with a self-issued certificate and prints a
one-time setup token to the console. Open `https://localhost:9080/` (or
the machine's address from elsewhere) and paste the token. The wizard also
asks for the administrator's username and password, HTTPS or plain HTTP and
the host name for passkeys, writes
`config.yaml` next to the binary (the CRL server on 9081, the data folder
`data/` beside it), starts OpenKCA on the same port and sends the browser
there. A `config.yaml` that is there already is used, also its certificate.
Run `./openkca setup` to use your own certificate or change the
ports later. Every setting is explained in `config.example.yaml`.

> **Security note:** a database password in `config.yaml` is stored in plain
> text and keeps that CA's keys unlocked while OpenKCA runs. Set one only for
> databases that need unattended CRL signing, and keep the file `chmod 600`.

## Learn more

| Document | Covers |
| --- | --- |
| [Features](docs/FEATURES.md) | everything OpenKCA does, database format |
| [Installation](docs/INSTALLATION.md) | packages, first start, container, commands, backups |
| [Configuration](docs/CONFIGURATION.md) | `config.yaml` step by step: HTTPS, proxies, TLS, databases, CRLs and OCSP |
| [ACME guide](docs/ACME.md) | automatic certificates step by step: certbot, Caddy, Traefik and others |
| [Connectors](docs/CONNECTORS.md) | EST and ACME in detail |
| [Security](docs/SECURITY.md) | password handling, encryption, web hardening |
| [Development](docs/DEVELOPMENT.md) | building, releases, translations, tests |

## License

OpenKCA is under the [BSD 3-Clause License](LICENSE).

The project was started on the basis of
[XCA](https://github.com/chris2511/xca).

The licenses of third-party software are in
[THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES).
