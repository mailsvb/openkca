# Installation guide

[← Back to README](../README.md)

How to install OpenKCA, start it for the first time and look after it later.
The settings in `config.yaml` have a [guide of their own](CONFIGURATION.md).

Contents:

1. [Choose a package](#choose-a-package)
2. [First start](#first-start)
3. [Linux: rpm package](#linux-rpm-package)
4. [Windows: MSI](#windows-msi)
5. [Container](#container)
6. [Commands](#commands)
7. [Users and forgotten passwords](#users-and-forgotten-passwords)
8. [Data folder and backups](#data-folder-and-backups)
9. [Updates from old versions](#updates-from-old-versions)

## Choose a package

| You have | Take | Configuration file |
| --- | --- | --- |
| openSUSE, SLES, Fedora, RHEL | the [rpm](#linux-rpm-package), runs as a service | `/var/lib/openkca/config.yaml` |
| Windows | the [MSI](#windows-msi), runs as a service | `C:\ProgramData\OpenKCA\config.yaml` |
| Docker, Podman, Kubernetes | the [container image](#container) | `/var/lib/openkca/config.yaml` in the volume |
| anything else, or just a try | the single binary | `config.yaml` next to it |

All of them are in the [README](../README.md#get-it). Everything OpenKCA
stores is in the folder `data` next to the configuration file.

## First start

```mermaid
flowchart LR
    A[Start OpenKCA] --> B[Copy the setup token<br/>from the console or log]
    B --> C[Open https://host:9080<br/>and paste it]
    C --> D[Choose a password<br/>and HTTPS or HTTP]
    D --> E[Sign in]
```

Without an administrator account OpenKCA serves a **setup wizard**, always
over HTTPS. It asks for a one-time **setup token**, so that nobody else can
take over a new installation:

| Started as | Where the token is |
| --- | --- |
| binary | on the console |
| rpm | `sudo journalctl -u openkca \| grep setup_token` |
| container | `docker logs openkca` |

The browser warns about the self-issued certificate once. Then the wizard
asks for:

| Question | Answer |
| --- | --- |
| Username | `admin`, unless you change it |
| Password | at least 8 characters |
| HTTPS or HTTP | HTTPS, unless a TLS proxy such as nginx or Traefik is in front |
| Host name for passkeys | optional: the name you open OpenKCA with, such as `ca.example.org`. An IP address does not work |

**Apply** writes the account and `config.yaml` and starts OpenKCA on the same
port. The browser follows after a few seconds.

> [!TIP]
> The link `https://<host>:9080/setup?token=…` fills in the token.

### With a prepared configuration file

You can write `config.yaml` first, with everything you need. As long as there
is no administrator, the wizard still appears, on the port in
`general.listen`. It changes only `general.https`, and only if you choose
otherwise; the host name for passkeys is then a matter of the file.

What it offers depends on your
[certificate settings](CONFIGURATION.md#https-with-your-own-certificate):

| The certificate is | The wizard |
| --- | --- |
| valid | uses it already and suggests HTTPS |
| faulty | does not offer HTTPS and says what is wrong. Correct the file and **check again**, or go on with HTTP |
| not set | uses the self-issued one, and suggests HTTPS if `https` is `true` |

If you choose HTTP, the self-issued certificate is deleted. If the folder of
the configuration file cannot be written, OpenKCA stops with an error.

## Linux: rpm package

The rpm runs OpenKCA as the service `openkca`, under a user of the same name.
The first start shows the [setup wizard](#first-start) on
`https://<host>:9080/`.

| Path | What |
| --- | --- |
| `/var/lib/openkca/config.yaml` | configuration, kept on updates |
| `/var/lib/openkca/data/` | data folder |
| `/usr/share/doc/openkca/` | `config.example.yaml` and these documents |

| To | Run |
| --- | --- |
| restart after a change of the file | `sudo systemctl restart openkca` |
| change ports, administrator or HTTPS | `sudo openkca setup`, which offers to restart |
| set everything up without the browser | `sudo -u openkca openkca setup`, then restart |
| read the log | `sudo journalctl -u openkca` |

> [!IMPORTANT]
> The service may write only to `/var/lib/openkca` and sees nothing under
> `/home` and `/root`. Certificate files must be somewhere else, and the user
> `openkca` must be able to read them.

## Windows: MSI

The installer asks for HTTPS, the certificate and key, the ports and the
administrator's password. The username is `admin`; change it later on the
Profile page. Clear the box for HTTPS if a TLS proxy is in front, and leave
the certificate empty for a self-issued one.

| Path | What |
| --- | --- |
| `C:\Program Files\OpenKCA\` | `openkca.exe`, `config.example.yaml` and these documents |
| `C:\ProgramData\OpenKCA\config.yaml` | configuration, kept on updates |
| `C:\ProgramData\OpenKCA\tls.crt`, `tls.key` | the certificate and key from the installation |
| `C:\ProgramData\OpenKCA\data\` | data folder |

- **To change settings**, run `"C:\Program Files\OpenKCA\openkca.exe" setup`
  in a terminal opened as Administrator. It offers to restart the service.
- **Messages** are in the Application event log, source `OpenKCA`.
- **`C:\ProgramData\OpenKCA`** can be opened by SYSTEM and administrators
  only. It stays when OpenKCA is removed.
- The installer opens the Windows Firewall for OpenKCA. The service restarts
  by itself after a failure.
- The MSI is not code-signed, so SmartScreen asks before it runs.

### Without questions

```bat
msiexec /i openkca_X.Y.Z_windows_amd64.msi /qn OKCA_PASSWORD=... OKCA_HTTPS=1 OKCA_PORT=9443
```

| Property | Default | Meaning |
| --- | --- | --- |
| `OKCA_PASSWORD` | | at least 8 characters, no `"`, not ending in `\` |
| `OKCA_HTTPS` | `0` | `1` for HTTPS |
| `OKCA_PORT` | `9080` | web UI |
| `OKCA_CRL_PORT` | `9081` | CRL server, `0` turns it off |
| `OKCA_TLS_CERT`, `OKCA_TLS_KEY` | | full paths of PEM files |

## Container

The image `ghcr.io/mailsvb/openkca` has the tags `X.Y.Z`, `X.Y` and `latest`,
for amd64 and arm64.

```yaml
services:
  openkca:
    image: ghcr.io/mailsvb/openkca:X.Y.Z
    restart: unless-stopped
    ports: ["9080:9080", "9081:9081"]
    volumes: ["openkca:/var/lib/openkca"]
    read_only: true
    tmpfs: [/tmp]
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
volumes:
  openkca:
```

The same without Compose:

```sh
docker run -d --name openkca --restart unless-stopped \
  -p 9080:9080 -p 9081:9081 -v openkca:/var/lib/openkca \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
  ghcr.io/mailsvb/openkca:X.Y.Z
```

Then follow the [first start](#first-start).

| Path in the volume | What |
| --- | --- |
| `/var/lib/openkca/config.yaml` | configuration |
| `/var/lib/openkca/tls.crt`, `tls.key` | certificate and key copied by `setup --copy-tls` |
| `/var/lib/openkca/data/` | data folder |

Good to know:

- **Ports:** keep `9080` and `9081` in the container and map others with `-p`.
- **Changing `config.yaml` by hand:** use a bind mount or `docker cp`, then
  `docker restart openkca`.
- **Bind mounts** must be writable by user `1000`:
  `sudo chown 1000:1000 dir && chmod 700 dir`.
- **Behind a TLS proxy:** keep plain HTTP and list the proxy, or the range of
  the Docker network such as `172.16.0.0/12`, in
  [`trusted_proxies`](CONFIGURATION.md#behind-a-tls-proxy).
- **What is inside:** the program and nothing else, so no shell and no list
  of public CAs. Times are in UTC.

### Setup without the browser

```sh
docker run --rm -it -v openkca:/var/lib/openkca ghcr.io/mailsvb/openkca setup

# without questions
printf '%s\n' "$PASSWORD" | docker run --rm -i -v openkca:/var/lib/openkca \
  ghcr.io/mailsvb/openkca setup --password-stdin

# with your own certificate, copied into the volume
docker run --rm -v openkca:/var/lib/openkca -v "$PWD/tls:/tls:ro" \
  ghcr.io/mailsvb/openkca setup --tls-cert /tls/cert.pem --tls-key /tls/key.pem --copy-tls
```

### Health check

`docker ps` shows the container as `healthy` or `unhealthy`. Every 30 seconds
the image asks OpenKCA for `/healthz`, which answers `ok` without a sign-in.
That says only that the web server answers, nothing about the databases.

- **Why a check failed** shows
  `docker inspect -f '{{json .State.Health}}' openkca`.
- **Docker does not restart** an unhealthy container; it only marks it.
- **Kubernetes ignores** the image's check. Point an `httpGet` probe at
  `/healthz`.
- **After a change** of `listen` or `https`, the check fails until you restart
  the container.
- **With another configuration file**, tell the check about it:

  ```yaml
  healthcheck:
    test: ["CMD", "/usr/bin/openkca", "healthcheck", "--config", "FILE"]
  ```

### Verify the image

```sh
gh attestation verify oci://ghcr.io/mailsvb/openkca:X.Y.Z --owner mailsvb
```

This checks that the image was built by this repository's release workflow.

## Commands

| Command | What it does |
| --- | --- |
| `openkca` or `openkca serve` | runs the server |
| `openkca setup` | asks for HTTPS, certificate, ports and the administrator |
| `openkca set-password` | sets a new password for the administrator |
| `openkca healthcheck` | checks that the server answers; exit status 0 or 1 |
| `openkca version` | prints the version |

All but the last take `--config FILE`. Without it they use the package's file,
or `config.yaml` next to the program.

### `setup` in scripts

With any of these options `setup` asks nothing. What you leave out keeps its
value.

```sh
echo "$PASSWORD" | openkca setup --https=true --port 9443 --password-stdin
```

| Option | Meaning |
| --- | --- |
| `--https=true` or `false` | HTTPS or plain HTTP, the default for a new file |
| `--port N` | port of the web UI |
| `--crl-port N` | port of the CRL server, `0` turns it off |
| `--tls-cert F --tls-key F` | PEM certificate and key; both empty: self-issued |
| `--copy-tls` | copies them next to the configuration as `tls.crt` and `tls.key` |
| `--username NAME` | the administrator's username |
| `--password-stdin` | reads the password from stdin |
| `--password P` | the password; other programs on the machine can see it |

`setup` changes only these lines of the file and keeps the rest, comments
included. It offers to restart the service of the rpm and the MSI; otherwise
restart OpenKCA yourself.

## Users and forgotten passwords

Users are not in `config.yaml` but in `data/.openkca/server-users.json`, with
their password hashes, the public keys of their passkeys and the hashes of
their backup codes.

- **More users:** the administrator adds them on the **Users** page. They are
  managers; [Security](SECURITY.md) says what they may do.
- **Your own login:** change it on the **Profile** page.
- **Forgotten password of the administrator:** run `openkca set-password` and
  restart OpenKCA.
- **Usernames** have 1 to 64 letters, digits or `. _ - @ +`. Upper and lower
  case make no difference.

## Data folder and backups

```
config.yaml
data/
├── ca-root.okca           a database, listed on the login page
├── ca-root.okca.lock      there while OpenKCA has the database open
├── old-ca.xdb             an XCA database, imported and deleted at its first login
├── ca/<database>/<authority ID>/
│   └── ca.crt, crl.der    what is published for a CA
└── .openkca/              OpenKCA's own files
    ├── server-users.json  users
    ├── tls.crt, tls.key   self-issued certificate
    ├── audit.db           the server's audit log
    └── backup/            <name>.<yyyyMMddHHmmss>.okca
```

**OpenKCA makes a backup** of a database after an import, before it upgrades
one from an older version, and before changes that rewrite all of it. It
keeps at most 10, none older than 90 days, and always the newest; the
database's options change that.

> [!IMPORTANT]
> These backups are on the same disk. Copy the folder with `config.yaml` and
> `data` somewhere else regularly.

**Older backups are deleted** and a new one is made when you change a
password, remove an unlock method, or make a new backup code or data key.
The old ones would still open with what you replaced.

Only one OpenKCA can have a database open. One kept open in the background is
locked as long as OpenKCA runs.

## Updates from old versions

Updates keep the configuration and the data. These versions changed
something you may notice:

| From | What happens |
| --- | --- |
| 0.26 or earlier | Passkeys move from `server-passkeys.json` into `server-users.json`; the old file becomes `server-passkeys.json.old`. Copy both first if you may go back: the older version knows no security keys, backup codes or accounts without a password |
| 0.25 or earlier | The server password becomes that of the administrator `admin`. OpenKCA takes `general.password_hash` out of the configuration, or ignores it with a warning if it cannot write the file. To go back, set a password with the old version's `openkca setup` |
| 0.20 or earlier (rpm) | `/var/lib/openkca/initial-password` holds the first password until you set a new one |
| 0.13 or earlier | The ports were `:9443` with HTTPS and `:9080` for CRLs, and the data folder was `data_dir`. If the file leaves these out, OpenKCA moves to plain HTTP and the new ports. Set `crl.listen: ":9080"` to keep addresses that are in certificates already |
| 0.13 or earlier (rpm) | The configuration and databases move from `/etc/openkca` and `/var/lib/openkca` to `/var/lib/openkca` and its `data` folder, with their ports. A changed old file stays as `config.yaml.rpmsave`, which you can delete |

A new installation can be given `general.password_hash`, an argon2id hash:
without an account yet, it becomes the password of `admin`.
