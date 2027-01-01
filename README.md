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

OpenKCA is made to run as a container. The image is a minimal one built on
`scratch`, for amd64 and arm64:

```sh
docker run -d --name openkca --restart unless-stopped \
  -p 9080:9080 -p 9081:9081 -v openkca:/var/lib/openkca \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
  ghcr.io/mailsvb/openkca
docker logs openkca                     # shows a one-time setup token
```

Open `https://<host>:9080/` and enter the token. The setup wizard asks for the
administrator's username and password, HTTPS or plain HTTP and the host name
for passkeys. The [installation guide](docs/INSTALLATION.md) has a Compose
file and everything else.

**Without a container**, take the single executable for Linux, Windows or
macOS (Apple silicon) from the
[releases page](https://github.com/mailsvb/openkca/releases) and start it. It
keeps `config.yaml` and the folder `data` next to itself and prints the token
to the console.

**From an rpm or MSI:** there are no new ones after 0.27.1. Your data
[moves into the container](docs/INSTALLATION.md#move-from-the-rpm-or-msi) in
a few steps.

> **Security note:** a database password in `config.yaml` is stored in plain
> text and keeps that CA's keys unlocked while OpenKCA runs. Set one only for
> databases that need unattended CRL signing, and keep the file `chmod 600`.

## Learn more

| Document | Covers |
| --- | --- |
| [Features](docs/FEATURES.md) | everything OpenKCA does, database format |
| [Installation](docs/INSTALLATION.md) | container, first start, moving from the rpm or MSI, commands, backups |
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
