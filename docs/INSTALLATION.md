# Installation guide

[← Back to README](../README.md)

How to install OpenKCA, start it for the first time and look after it later.
The settings in `config.yaml` have a [guide of their own](CONFIGURATION.md).

Contents:

1. [Container](#container)
2. [First start](#first-start)
3. [Executable](#executable)
4. [Move from the rpm or MSI](#move-from-the-rpm-or-msi)
5. [Commands](#commands)
6. [Users and forgotten passwords](#users-and-forgotten-passwords)
7. [Data folder and backups](#data-folder-and-backups)
8. [Updates from old versions](#updates-from-old-versions)

OpenKCA is made for a [container](#container) on Linux, with Docker, Podman or
Kubernetes. To try it, or where there is no Docker, take the
[executable](#executable). Everything OpenKCA stores is in the folder `data`
next to its configuration file.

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

Now follow the [first start](#first-start).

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
| container | `docker logs openkca` |
| executable | on the console |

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

## Executable

For Linux (amd64 and arm64), Windows (amd64) and macOS (Apple silicon) the
[releases page](https://github.com/mailsvb/openkca/releases) has an archive
with one executable, which needs nothing else:

```sh
./openkca
```

It keeps `config.yaml` and the folder `data` next to itself, or where
`--config FILE` says. It stops when you close the terminal; to have it start
with the computer, run it as a service with the means of your system. The
automatic tests run on Linux only.

## Move from the rpm or MSI

OpenKCA 0.27.1 was the last version with an rpm and an MSI. They keep running
but get no updates, also none for security. Your databases, users,
certificates and settings move into the container as they are:

```mermaid
flowchart LR
    A[Stop the service] --> B[Copy its folder]
    B --> C[Give the copy<br/>to user 1000]
    C --> D[Start the container<br/>with the copy]
    D --> E[Sign in and check]
    E --> F[Remove the package]
```

### From the rpm

Version 0.13 or older? Update the rpm to 0.27.1 first, which moves its files
to where they are now. Then:

```sh
# 1. stop the service and copy its folder
sudo systemctl disable --now openkca
sudo cp -a /var/lib/openkca /srv/openkca
sudo chown -R 1000:1000 /srv/openkca

# 2. start the container with the copy
docker run -d --name openkca --restart unless-stopped \
  -p 9080:9080 -p 9081:9081 -v /srv/openkca:/var/lib/openkca \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
  ghcr.io/mailsvb/openkca:X.Y.Z
docker logs openkca
```

The address, the certificate and the logins stay the same. Sign in, open a
database, and then remove the package:

```sh
sudo zypper remove openkca && sudo zypper removerepo openkca     # dnf remove openkca
```

That leaves the old folder `/var/lib/openkca`. Delete it once you are sure that
everything works: it holds your keys.

### From the MSI

1. Stop the service **OpenKCA** and copy `C:\ProgramData\OpenKCA` to the
   computer with Docker, here as `/srv/openkca`.
2. Run `sudo chown -R 1000:1000 /srv/openkca`.
3. If you use your own certificate, its path is still the one on Windows.
   Correct it:

   ```sh
   docker run --rm -v /srv/openkca:/var/lib/openkca ghcr.io/mailsvb/openkca:X.Y.Z \
     setup --tls-cert /var/lib/openkca/tls.crt --tls-key /var/lib/openkca/tls.key
   ```

4. Start the container as above, sign in, and then uninstall OpenKCA on
   Windows. `C:\ProgramData\OpenKCA` stays there until you delete it.

### What to look at

| If you had | Do this |
| --- | --- |
| other ports in `config.yaml` | map these, for instance `-p 9443:9443` |
| certificate files outside of the folder | mount them too, or copy them in with [`setup --copy-tls`](#setup-without-the-browser) |
| a database outside of the folder | move it to `data` and correct its `path` |
| a TLS proxy | add the Docker network to [`trusted_proxies`](CONFIGURATION.md#behind-a-tls-proxy) |
| a `password_file` from systemd | mount the file and enter its path |
| OpenKCA on another computer | point its host name to the new one: clients, and the CRL addresses in certificates, know that name |
| SELinux (Fedora, RHEL) | write `:Z` after the volume: `/srv/openkca:/var/lib/openkca:Z` |

`permission denied` in the log means that the copy does not belong to user
`1000`.

> [!IMPORTANT]
> Never run both on the same folder, and do not go on with the old one after
> the move: certificates issued there would be missing in the other.

## Commands

| Command | What it does |
| --- | --- |
| `openkca` or `openkca serve` | runs the server |
| `openkca setup` | asks for HTTPS, certificate, ports and the administrator |
| `openkca set-password` | sets a new password for the administrator |
| `openkca healthcheck` | checks that the server answers; exit status 0 or 1 |
| `openkca version` | prints the version |

All but the last take `--config FILE`. Without it they use
`/var/lib/openkca/config.yaml` in the container, otherwise `config.yaml` next
to the program.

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
included. Restart OpenKCA afterwards, in the container with
`docker restart openkca`.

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
├── old-ca.xdb             an XCA database, replaced by an OpenKCA one at its first login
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
