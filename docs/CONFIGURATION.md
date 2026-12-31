# Configuration

[← Back to README](../README.md)

All settings are in a YAML configuration file. OpenKCA reads `config.yaml`
next to its executable, or the file given with `--config`, the only command
line option of `serve`. The rpm, MSI and container builds read their
package's file instead (`/var/lib/openkca/config.yaml` for the rpm and the
container, `C:\ProgramData\OpenKCA\config.yaml` for the MSI). The data
folder is always `data` next to the configuration file: the databases, the
self-issued TLS certificate, the users' accounts and the backups.
`config.example.yaml` describes every setting.

```sh
# serve on http://<host>:9080/ (the listen address is in the config)
./openkca                          # config.yaml next to the executable
./openkca --config /var/lib/openkca/config.yaml

# ask for HTTPS or plain HTTP, the TLS certificate, the web UI port, the
# CRL port and the administrator's username and password and write them
# into the config (a new one if there is none) and the account
./openkca setup [--config FILE]

# the same without questions, for scripts and installers
echo "$PASSWORD" | ./openkca setup --https=true --port 9443 --password-stdin

# set a new password for the administrator (forgotten password); asks for
# it, or reads it from stdin. Restart OpenKCA afterwards.
./openkca set-password [--config FILE]

# check that the running server answers (exit status 0 or 1)
./openkca healthcheck [--config FILE]

# print the version
./openkca version
```

### First start

Without a configuration file, `serve` checks that it can write one in its
folder and then serves the **setup wizard** over HTTPS on `:9080`, with the
self-issued certificate in `data/.openkca` (the browser warns about it
once). The server prints a one-time **setup token** to the console and
the log (`journalctl -u openkca`, `docker logs`; the log field is
`setup_token`):

```
Finish the first start in the browser: open https://localhost:9080/
(from another machine: https://<this host>:9080/; the certificate is self-issued)
and enter this one-time setup token:

  3q2-…
```

Open `https://localhost:9080/`, or the machine's own address from another
computer, and paste the token. The wizard applies nothing without it
(`https://<host>:9080/setup?token=…` fills it in). It asks for

- the **administrator's username** (`admin` unless you change it) and
  **password** (at least 8 characters, twice),
- **HTTPS** (keeps the self-issued certificate; your own one later with
  `setup` or in the configuration) or **HTTP** (for a TLS proxy in front;
  the self-issued certificate is deleted),
- the **host name for passkeys**, `general.webauthn.rp_id` (optional; a
  domain name, no IP address).

**Apply** writes the account and the default configuration with these answers (the CRL
server on `:9081`), stops the wizard and starts OpenKCA on the same port;
after a few seconds the browser is sent to `https://` or `http://` on the
host and port it used for the wizard. When the folder of the configuration
file cannot be written, `serve` stops with an error instead.

The wizard also comes with a **configuration file that is there already**,
as long as there is no administrator account: write `config.yaml` with
everything you need, and finish the start in the browser. It then listens on
`general.listen`, always over HTTPS, and leaves out the host name for
passkeys. The [certificate settings](#tls-certificate) decide about HTTPS:

- **Valid**: HTTPS is chosen to begin with, and the wizard uses the
  certificate already.
- **Faulty**: HTTPS cannot be chosen. With the token, the wizard says what is
  wrong. Correct the file and **check again**, or go on with HTTP.
- **None**: as without a file, with the self-issued certificate. HTTPS is
  chosen to begin with when `https` is `true`.

The wizard changes only `general.https`, and only when you choose otherwise.

### Users

The administrator adds other users on the **Users** page of the web UI; they
are managers (see [Security](SECURITY.md)). Nothing about them is in the
configuration file.

All usernames, password hashes, public keys of passkeys and security keys and
hashes of backup codes are in `data/.openkca/server-users.json`.
The administrator changes their own on the **Profile** page of the web UI,
or, without access to it, with `openkca setup` (or `openkca set-password`);
a change made on the command line takes effect after a restart. A username has 1 to 64 letters, digits or `. _ - @ +`; upper and
lower case make no difference at the login.

**Update from 0.26 or earlier:** the passkeys, until then in
`server-passkeys.json`, move into `server-users.json` at the first start; the
old file is renamed to `server-passkeys.json.old` and no longer read. Copy
both files first if you may go back to the older version: it does not know
security keys, backup codes and accounts without a password, and would not
find the passkeys.

**Update from 0.25 or earlier:** the server password becomes the password of
the administrator `admin` at the first start. Sign in with that username
and the password you had; passkeys, which become the administrator's, and
databases are not affected. OpenKCA takes `general.password_hash` out of the configuration file. Where it cannot
write the file, it logs a warning and ignores the key from then on. To go
back to 0.25, set a password again with that version's `openkca setup`.

A new installation can still be given `general.password_hash`, an argon2id
hash: with no account yet, it becomes the password of `admin` in the same
way.

### `setup`

`setup` changes
only the lines it asks about and keeps everything else in the file,
comments included. When it changed the configuration of the rpm's or the
MSI's service it offers to restart it; otherwise restart OpenKCA yourself.

| `setup` flag            | Meaning                                                    |
| ----------------------- | ---------------------------------------------------------- |
| `--https=true\|false`   | serve HTTPS, or plain HTTP (the default for a new file)    |
| `--port N`              | web UI port                                                |
| `--crl-port N`          | CRL server port, `0` turns it off                          |
| `--tls-cert F --tls-key F` | PEM certificate and key, checked to be a pair; both empty: self-issued |
| `--copy-tls`            | copy them next to the configuration (`tls.crt`, `tls.key`) |
| `--username NAME`       | the administrator's username; empty keeps the current one, at first `admin` |
| `--password-stdin`      | read the administrator's password from stdin               |
| `--password P`          | the administrator's password (visible to other processes); empty keeps the current one |

With any of these flags `setup` asks nothing; what is not given keeps its
current value.

```yaml
general:
  listen: ":9080"
  https: true
crl:
  listen: ":9081"
  base_urls:
    - http://pki.example.org
    - http://pki.lan:9081
databases:
  - name: Home Lab CA
    type: file
    path: homelab.okca
    password: "…"
```

| `general` key    | Default  | Meaning                                                          |
| ---------------- | -------- | ---------------------------------------------------------------- |
| `listen`         | `:9080`  | listen address (all interfaces by default)                       |
| `https`          | `false`  | `true` serves HTTPS; `false` plain HTTP, e.g. for a TLS proxy in front (below) |
| `tls_cert`       |          | certificate, PEM or PKCS#12; without it a self-issued certificate is used ([below](#tls-certificate)) |
| `tls_key`        |          | PEM key for `tls_cert`, unless that file has it                  |
| `tls_ca`         |          | CA certificates to send along, PEM or PKCS#12                    |
| `tls_cert_pw`, `tls_key_pw`, `tls_ca_pw` | | passwords of these files; or `tls_cert_pw_file` and so on, a file that holds it |
| `tls_pqc_…`      |          | the same for an ML-DSA certificate: `tls_pqc_cert`, `tls_pqc_key`, `tls_pqc_cert_pw`, … |
| `tls_pqc_without_cross` | `false` | use `tls_pqc_cert` also without a cross certificate        |
| `trusted_proxies`|          | IP addresses or CIDR ranges of reverse proxies whose `X-Forwarded-For` and `X-Forwarded-Proto` count |
| `idle_timeout`   | `30m`    | idle timeout of server and database sessions                     |
| `max_session`    | `12h`    | how long a login lasts at most, also while it is used            |
| `device_bound_sessions` | `true` | ties a login to its device in browsers that can (Device Bound Session Credentials); `false` turns it off for all |
| `max_upload_mb`  | `256`    | largest upload (database file or items to import), in MB         |
| `webauthn`       |          | security keys and passkeys as unlock methods, and for the server login (below) |

| `webauthn` key | Default | Meaning |
| -------------- | ------- | ------- |
| `rp_id`   |  | the host name users open OpenKCA with (a domain name, not an IP address); without it security keys and passkeys are off |
| `rp_name` | `OpenKCA` | the name authenticators show |
| `open_databases` | `true` | a server passkey opens the databases that let it at the server login; `false`: only in the database's own login |
| `origins` | `https://<rp_id>` and `https://<rp_id>:<port of listen>` (with `https: false` only `https://<rp_id>`) | `https://` origins on `rp_id` or a subdomain that may use them |

Security keys and passkeys are bound to `rp_id`: one added under
`ca.example.org` does not work when OpenKCA is opened by another name or
an IP address. A database without a password then opens only with its
backup code, so keep one of the two before changing `rp_id`. Browsers
refuse WebAuthn on a certificate warning, so the browser must trust
OpenKCA's TLS certificate (for example one issued by one of your CAs).

With `rp_id` set, the **Profile** page (account menu) also adds passkeys
and security keys for the server login. The login page then offers "Sign in
with a passkey" and "Sign in with a security key". They are bound to `rp_id`
too: an account without a password needs its backup code, or for the
administrator `openkca set-password`, when `rp_id` changes.

Relative paths (`tls_cert`, `tls_key`, …) are relative to the configuration
file's folder; unknown keys are an error. The data folder `data` next to
the file, with the `.okca` and `.xdb` files, is rescanned on every page
load. It cannot be configured: an old `data_dir` key is ignored with a
warning at startup.

| `crl` key   | Default | Meaning                                                                  |
| ----------- | ------- | ------------------------------------------------------------------------ |
| `listen`    | `:9081` | plain HTTP address for CRLs and CA certificates; `""` turns it off       |
| `base_urls` |         | `http://` URLs under which that server is reachable, in the order clients should try them |

Up to 0.13.0 the defaults were `:9443` with `https: true` for the web UI
and `:9080` for the CRL server, and the data folder was `data_dir`. A
configuration that leaves out `general.listen`, `general.https` or
`crl.listen` moves to plain HTTP and the new ports; set them explicitly to
keep the old ones, in particular `crl.listen: ":9080"` to keep serving the
CRL URLs already written into certificates with that port. Configurations
written by `setup`, the MSI and the rpm set all three. The rpm moves
`/etc/openkca/config.yaml` and the databases on the upgrade
([rpm package](#rpm-package)).

## Behind a TLS proxy

With `https: false` OpenKCA serves the web UI over plain HTTP and leaves TLS
to a reverse proxy (nginx, Caddy, Traefik, a Cloudflare Tunnel, ...). List
the proxy in `trusted_proxies`:

```yaml
general:
  listen: "127.0.0.1:9080"   # only the proxy on this host reaches it
  https: false
  trusted_proxies: ["127.0.0.1"]
```

For requests from a trusted proxy the client is the rightmost address in
`X-Forwarded-For` that is not a trusted proxy itself, which the login rate
limit and the audit log use, and the request counts as encrypted when the
first `X-Forwarded-Proto` is `https`: then the cookies are `Secure` and
HSTS is sent. Forwarding headers from anyone else are ignored. Without
`trusted_proxies` every client looks like the proxy: one client's failed
logins lock out everyone for a minute, and OpenKCA warns at startup.

If connectors refuse requests with 403 because of the proxy, the log names
its address once and a connector's page opened through it says what to
change.

The proxy must pass on these headers. With another `Host`, OpenKCA may also
refuse the forms of older browsers as sent by another website:

| Header              | Value                  | Without it |
| ------------------- | ---------------------- | ---------- |
| `Host`              | the name the client used, with its port if it is not the default | the web UI shows connector URLs with the proxy's internal address, and ACME clients fail (or set [`acme.base_url`](#behind-a-proxy)) |
| `X-Forwarded-Proto` | `https`                | the request counts as unencrypted, and connectors refuse it |
| `X-Forwarded-For`   | the client's address   | every client has the proxy's address |

Caddy and Traefik send all three on their own. nginx replaces `Host` with
the address in `proxy_pass` unless told otherwise, and Apache needs
`ProxyPreserveHost On`. OpenKCA does not read `X-Forwarded-Host`. For nginx:

```nginx
location / {
    proxy_set_header Host $http_host;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_pass http://127.0.0.1:9080;
}
```

### Cloudflare

Cloudflare sends the three headers, so OpenKCA needs no other settings than
these:

- List in `trusted_proxies` what connects to OpenKCA: for a Cloudflare
  Tunnel the address of `cloudflared` (`127.0.0.1` on the same host, its
  container address with Docker); for a proxied DNS record
  [Cloudflare's address ranges](https://www.cloudflare.com/ips/).
- For a tunnel, leave the origin setting `httpHostHeader` empty: it
  replaces `Host`.
- Exclude `/.well-known/est/`, `/acme/` and `/tos` from Cloudflare Access
  logins and bot challenges, and `/acme/` from caching. EST and ACME clients
  are not browsers and cannot pass them, and `/tos` holds the terms of
  service their users have to be able to read.
- ACME checks go from OpenKCA straight to the host being checked, not
  through Cloudflare. A name that Cloudflare proxies leads to Cloudflare,
  which answers port 443 itself: use `dns-01` or `http-01` for it, not
  `tls-alpn-01`.
- Cloudflare ends the TLS connection, so a client certificate for EST
  re-enrollment does not reach OpenKCA. Let those clients connect to
  `est.listen` directly ([EST connectors](#est-connectors)).

OpenKCA can be opened over plain HTTP directly as well (the cookies are
then not `Secure`, and the login page warns when the browser shows an
`http://` address; behind a TLS proxy, trusted or not, it does not), but the password and
the session then travel in clear text: do that only on a trusted network
or `localhost`.

## TLS certificate

Without `tls_cert`, OpenKCA creates a self-signed certificate (CN `OpenKCA`,
SANs `localhost`, `127.0.0.1`, `::1`, valid 365 days) on first start, reuses it
and replaces it automatically once it has expired. Browsers on other machines
will warn about the name until you pass a certificate for the real host name.

`tls_cert` is either a PEM file, with its key in `tls_key`, or a PKCS#12 file
(`.p12`, `.pfx`) with both:

```yaml
general:
  https: true
  tls_cert: web.p12
  tls_cert_pw: "…"          # or tls_cert_pw_file: /run/secrets/web
```

CA certificates between yours and the root CA can be in `tls_cert` too, or in
`tls_ca`; OpenKCA sorts them and does not send root CAs. Private keys in
`tls_ca` are not used: OpenKCA issues no certificates for itself, so a CA
alone is no certificate for HTTPS. As with a database's password, a
`…_pw_file` can be a mounted secret, and so can the certificate's files, also
with `${CREDENTIALS_DIRECTORY}/`.

When OpenKCA starts with `https: true`, or with `est.listen`, it checks these
files:

- **It stops with an error** when it cannot serve HTTPS: a file is missing, a
  password is wrong, or the key belongs to another certificate. It never
  goes on with plain HTTP or the self-issued certificate.
- **It logs a warning** when it can but clients will refuse the certificate:
  it has expired, has no DNS name or IP address, is not for servers, or no CA
  in `tls_ca` issued it. The setup wizard takes such a certificate as faulty.

Changed files are read again within a minute, without a restart, so a renewed
certificate only has to be put in their place. If they are faulty then, the
certificate before stays in use and the log says why. New settings in
`config.yaml` need a restart.

### Post-quantum certificate

With `tls_pqc_cert` OpenKCA has a second certificate, with an ML-DSA key.
Clients say which signatures they can check when they connect: those with
ML-DSA and TLS 1.3 get this one, all others `tls_cert`. Both use the same
address and port, also for ACME and EST. The encryption itself is
post-quantum safe with current clients in any case (X25519MLKEM768); this
certificate protects against someone who can forge the classic signature.

A client that can check ML-DSA need not trust the ML-DSA CA. Current
versions of Chrome, curl and Go are such clients: one that knows only your
classic root CA would refuse the connection. A **cross certificate** avoids
this: a second certificate for the ML-DSA root's key, signed by the classic
root. OpenKCA sends it along, and clients that trust either root accept the
certificate. To make it in OpenKCA:

1. Open the ML-DSA root CA and choose **Similar certificate**.
2. Set **Signed by** to the classic root CA, and **Key** to *Existing key*,
   the ML-DSA root's. Leave the subject as it is and turn on *Authority key
   identifier*.
3. Create it, and export it as PEM.

```yaml
general:
  https: true
  tls_cert: web.p12
  tls_cert_pw: "…"
  tls_ca: classic-root.pem  # lets OpenKCA check the cross certificate
  tls_pqc_cert: web-pqc.p12
  tls_pqc_cert_pw: "…"
  tls_pqc_ca: cross.pem     # and CAs in between, if there are any
```

OpenKCA uses only `tls_cert`, and logs why, when the cross certificate is
missing, the ML-DSA files are faulty or one of the certificates has expired.
It never stops because of them. If every client trusts the ML-DSA CA, or
`tls_cert` is from a public CA that signs no cross certificate,
`tls_pqc_without_cross: true` has the certificate used all the same; clients
that check ML-DSA but do not trust its CA then fail.

Behind a TLS proxy these settings do nothing: clients see the proxy's
certificate.

## Databases

Each entry of `databases` names one OpenKCA database:

| Key        | Meaning                                                                    |
| ---------- | -------------------------------------------------------------------------- |
| `name`     | the name shown in the web UI (unique)                                       |
| `type`     | `file`, the only type: a `.okca` file                                        |
| `path`     | the file, relative to the data folder; may be in a subfolder, never outside it   |
| `password` | optional: the database's background secret or one of its passwords, to keep it open in the background |
| `password_file` | instead of `password`: a file that holds it (below) |

A database with a `password` is opened when OpenKCA starts and stays open
with its data key unlocked, so that OpenKCA can do CA work on it on its own.
Logging into it in the web UI still needs
one of its unlock methods; the web session unlocks its own copy of the key.

When such a database cannot be opened, because its file is missing, another
process has it locked or the password is wrong, OpenKCA starts all the
same and serves everything else. It logs the reason, shows it on the start
page and on the database's Unlock methods page, and tries again after 5
seconds, then less and less often, at least every 5 minutes. Each try reads
the configuration file anew, so a corrected password or a file put back
needs no restart. A secret that no longer fits, for instance after
restoring an older backup, is replaced on the Unlock methods page: open
the database there with a password and create the Background method again,
or choose **Stop background**.

The usual way to set this up is the **Background** unlock method in the
web UI (Unlock methods → Create → Background), which takes effect at once,
without a restart. OpenKCA generates a random 256-bit secret, adds it to
the database as an unlock method of type `background` and writes it to the
database's entry as `password: "okca-bg1:<method UUID>:<secret>"`, adding
the entry (named after the file) when the database is not listed yet.
Such a secret opens only its background method: it cannot be used to log
in. While the database is open in the background the method cannot be
added again; removing it takes the secret out of the file (the entry
stays, without `password`), closes the database in the background, stops
its connectors and automatic CRL signing, and deletes the method. People
who have the database open in the web UI stay logged in. OpenKCA keeps
the file's comments, layout and owner; it sets the mode to
0600 when it writes a secret (except on Windows, where the installer
restricts the folder). It writes a new file and puts it in place of the old
one, so a full disk or a crash cannot damage the configuration. Where that
is not possible, such as for a single file mounted into a container, it
writes the file in place and restores it when that fails.

A plain password typed into `password` by hand keeps working as before:
it opens one of the database's passwords. That password cannot be changed
or removed in the web UI while the database is open in the background;
**Stop background** on its row takes it out of the file and closes the
database in the background, and it stays a password of the database. The
data key cannot be replaced while a database is open in the background,
since that would leave the background session behind. Other unlock methods
can be added and removed as usual. Keep a configuration file with passwords
readable by its owner only; OpenKCA warns at startup otherwise.

With `password_file` the password comes from a file of its own, relative to
the configuration file's folder: for a configuration that is read-only or
not secret. A line break at its end is ignored. It can be a mounted
Kubernetes or Docker secret, or a systemd credential:

```ini
# systemctl edit openkca
[Service]
LoadCredential=homelab:/etc/openkca/homelab.secret
```

```yaml
    password_file: ${CREDENTIALS_DIRECTORY}/homelab
```

OpenKCA never writes such a file, so the background of that database is
turned on and off in the configuration, not in the web UI. Give the
database a password of its own for this (Unlock methods → Create →
Password), so that it can be replaced alone.

The Unlock methods page shows when the background work of a database last
ran and what it could not do, such as signing a CA's CRL.

A database without `password` is only listed under its name, also while its
file is missing. Configured
databases come first on the login page; all other `.okca` and `.xdb` files
directly in the data folder are listed after them and work as before.
A configured name (the file name without `.okca`) is taken for new and
uploaded databases. Only `.okca` files can be configured: open an XCA
database once in the web UI to convert it, then configure the `.okca` file.

## CRL publishing

Every CA (root and subordinate) publishes two files, addressed by its
authority ID, which survives renaming and renewing with the same key:

| URL                        | Content                                        |
| -------------------------- | ---------------------------------------------- |
| `/<authority ID>.crl`      | the CA's newest CRL (DER, `application/pkix-crl`) |
| `/<authority ID>.crt`      | the CA certificate (DER, `application/pkix-cert`) |
| `/<authority ID>.pem`      | the CA certificate (PEM)                       |

The plain HTTP server (`crl.listen`) answers only these and
[OCSP requests](#ocsp), with ETag,
Last-Modified and a 5 minute `max-age`, for the CAs of all databases,
open or not; anything else is 404. Only the last path element counts, so
a base URL may have a path (`http://host/pki`) whether or not a proxy
strips it. The files are kept in the CA's folder (`ca.crt`, `crl.der`)
and only replaced, never removed: a CA in the trash keeps serving them.
Behind a reverse proxy or an ingress on port 80, the base URLs need no
port; otherwise include `:9081`. CRLs are served over HTTP, not HTTPS,
as RFC 5280 recommends, which avoids a validation loop.

The CA page lists its URLs below every base URL. With base URLs
configured, the editor, the purpose profiles and the renew dialog offer
"CRL distribution point" and "CA issuer (AIA)", checked by default, and
"OCSP responder (AIA)" ([below](#ocsp)):

- **CDP:** all base URLs, as mirrors of one CRL in one distribution point,
  which clients try in order. Put first the address most clients reach.
- **AIA:** one `caIssuers` entry per base URL.
- Free-text entries in the editor are added after them (one distribution
  point each, as OpenSSL does); entries naming the same URLs are dropped.
- Templates store both choices and set the boxes when applied (the
  template export leaves them out).
- Renewing with the boxes checked replaces earlier published URLs with
  the current ones and keeps other entries; unchecked, the extensions are
  copied unchanged.
- Self-signed certificates and requests never get them.

**What is on a CRL.** A revocation is listed while its certificate is in
the database (live or in the trash) and until 30 days after it expired.
The certificate's expiry is recorded with the revocation, so a revoked
certificate purged from the trash stays listed until then. Only
certificates the CA issued that are in the database can be revoked;
revocations without a known certificate (from older versions) are kept
but not published, as the revocations page shows. A generated CRL
replaces the CA's previously generated one (the CRL number keeps
counting); imported CRLs stay.

**Automatic signing.** In databases kept open in the background, OpenKCA
signs a new CRL for every CA whose key is protected by the database
password: a first one, after every change of its revocations
(revoke, unrevoke, edit, renewal with revocation, entries aging out) and
once half of the current CRL's validity has passed. A CA key with its own
password, and every database without a configured password, is signed
by hand: the CA page's "Re-sign CRL now" uses the CA's defaults, "Generate
CRL…" offers all options. The CA page says which applies.

**CRL interval.** New root CAs get 180 days, new subordinate CAs 7 days
(database options; each CA's value can be changed on its page). Clients
cache a CRL until its next update, so a revocation reaches them only
then: keep the interval of CAs that issue end-entity certificates short.

**Expiry monitoring.** OpenKCA checks every published CRL hourly and
right after a new one is published. It logs a warning once 80% of a
CRL's validity (this update to next update) has passed, about 1.4 days
before the next update of a 7-day CRL, and an error once the next update
has passed, and shows the same on the databases page. Automatically
signed CRLs are renewed at half their validity, so they never warn. An
expired CRL makes many clients reject every certificate below that CA.

## OCSP

The same plain HTTP server is an OCSP responder (RFC 6960) at
`<base URL>/ocsp`, one address for every CA: a request names its CA by
hashes of the CA's name and key. It answers POST and GET, SHA-1 to SHA-512
issuer hashes, up to 50 certificates per request, and returns a nonce of up
to 128 bytes. Try it with

```sh
openssl ocsp -issuer ca.pem -CAfile root.pem -cert server.pem \
  -url http://pki.example.org/ocsp
```

**Which CAs.** Those of databases [kept open in the background](#databases);
for all others the answer is `unauthorized`. There is nothing to configure
besides `crl.listen` and `crl.base_urls`. The CA page says whether requests
are answered, and what is missing if not.

**Responder certificates.** Every CA has a certificate that signs its
responses (extended key usage OCSP signing, with "no check"), so the CA key
is not used for them. It has a P-256 key, or for a post-quantum CA a
post-quantum one, is valid for 30 days, and is replaced after 15. It is not
in the list of certificates; the audit log records each one. A CA key with
its own password cannot issue it alone: the CA page's "Issue OCSP
responder" asks for the password and makes one that is valid for a year.
OpenKCA then answers with the CA key locked, and shows a notice in the
database when 80% of that time has passed.

**Answers.** `good`, `revoked` with date and reason, or `unknown` for a
serial number that the CA has not issued as far as the database knows.
Certificates in the trash count as issued; a good one purged from the trash
is unknown from then on, a revoked one stays revoked. "CA properties"
changes what is said of unknown ones: `revoked` (as RFC 6960 allows for
certificates that were never issued), no answer (`unauthorized`), or OCSP
off for this CA.

**How fresh.** A revocation counts within moments. A response may be used
for 12 hours (`nextUpdate`), so that servers which staple it get over an
outage; HTTP caches may keep one for 5 minutes, and do not keep those with a
nonce or about unknown certificates.

**In certificates.** With base URLs, "OCSP responder (AIA)" is offered when
certificates are created, by templates and connectors, and when renewing. It
is checked by default only if the CA is answered for: a certificate that
names a silent responder makes strict clients wait or refuse it. The review
warns about that. Certificates issued before get the address when they are
renewed. For a connector or a template that already exists, check the box
once.

**Behind a proxy**, pass `/ocsp` and everything below it on unchanged: the
request in a GET is base64 and may contain `//`, which nginx joins unless
`merge_slashes off;` is set. Clients must reach it over plain HTTP.

Single requests are not in the audit log.

Earlier versions kept an OpenSSL index (`index.txt`) in every CA's folder
for `openssl ocsp -index`. OpenKCA deletes these files when it opens the
database; the certificate export has the same index as a file.

## EST connectors

An EST connector (RFC 7030) lets devices and services request certificates
from a CA of a database without anyone logged in. Connectors are set up in
the web UI, on the database's **Connectors** tab: a name, a label, the
issuing CA, a user name and password, the key types a request may use,
rules for the subject and the alternative names, and the properties of the
issued certificates (validity and extensions, started from a purpose or a
template as in the certificate editor). Besides the names a request may ask
for, a connector can add fixed names to every certificate and copy the
subject's common name and e-mail address as names, if the rules for DNS
names and e-mail addresses allow them. The (i) next to each section of the
form explains its fields. If a connector is saved without a password,
OpenKCA asks whether to generate one and then shows it once; when editing,
an empty password keeps the current one. Certificates start to be valid 60
minutes before they are issued, so that devices whose clocks are behind
accept them at once; the length counts from there, and never from before
the CA's own start or by more than half the validity. The minutes are set
with the validity in expert mode (0 to 1440). Issued certificates are stored like any other,
without a private key; the list of connectors counts them.

A connector is served at `/.well-known/est/<label>/` on the web UI's
address, with these operations:

| Operation        | Method | Authentication | Answer |
| ---------------- | ------ | -------------- | ------ |
| `cacerts`        | GET    | none           | the CA and its issuers, base64 PKCS#7 |
| `csrattrs`       | GET    | none           | the accepted key algorithms |
| `simpleenroll`   | POST   | HTTP Basic     | the new certificate, base64 PKCS#7 |
| `simplereenroll` | POST   | the current certificate as TLS client certificate | the renewed certificate |

Requests must be base64 (or DER) `application/pkcs10`. A request that breaks
a rule is refused with 403 and the reasons as text, and recorded in the
audit log. `serverkeygen` and `fullcmc` are not supported.

A connector is active only when

- its database has a `password` in the `databases` section, so that
  OpenKCA keeps it open with its keys unlocked;
- its CA is valid, neither it nor a CA above it is revoked, and its key is
  protected by the database, not by a password of its own;
- its label is used by no other database; and
- the request reached OpenKCA, or a trusted proxy in front of it, over TLS.

Re-enrollment needs the client's certificate. The web UI never asks for one
(browsers would show a certificate picker), so either

- set `est.listen` (for example `":9443"`): an extra HTTPS server for EST
  only that asks for client certificates, with the web UI's TLS certificate;
  or
- let the TLS proxy check the client certificate and pass it in the header
  named by `est.client_cert_header`, as URL-encoded PEM. Only proxies in
  `trusted_proxies` are believed. For nginx:

```nginx
location /.well-known/est/ {
    ssl_verify_client optional_no_ca;
    proxy_set_header Host $http_host;
    proxy_set_header X-SSL-Client-Cert $ssl_client_escaped_cert;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_pass http://127.0.0.1:9080;
}
```

```yaml
est:
  listen: ""
  client_cert_header: X-SSL-Client-Cert
```

A quick test with curl and OpenSSL:

```sh
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout key.pem \
  -subj /CN=device1.example.com -outform DER | base64 > csr.b64
curl -u est:<password> -H 'Content-Type: application/pkcs10' --data-binary @csr.b64 \
  https://ca.example.org/.well-known/est/<label>/simpleenroll | base64 -d | openssl pkcs7 -inform DER -print_certs
```

## ACME connectors

An ACME connector (RFC 8555) is an ACMEv2 server for one CA of a database,
or for several with [profiles](#profiles).
certbot, Caddy, Traefik, acme.sh, cert-manager and other ACME clients get
and renew certificates from it on their own, once they have proven that
they control the names. Create one on the database's **Connectors** tab
with **Create → New ACME connector**. Its directory, the address clients
need, is

```
https://<this server>/acme/<label>/directory
```

on the web UI's address. A connector is active under the same conditions as
an [EST connector](#est-connectors): a database with a `password` in the
configuration, at least one profile with a valid CA whose key the database protects, a label no other
database uses, and TLS. `est.listen` does not serve ACME.

The preset rules suit a home or lab network: names under `.internal` and
`.local`, wildcards, private IP addresses, certificates valid 90 days, which
start an hour before they are issued, as with [EST](#est-connectors). For
other names, change the DNS patterns of the connector.

### Profiles

The section **Issuing CA** of the form has a tab for each profile: a name, a
CA and a lifetime in hours, days, months or years. Key types, names and
extensions are the same for all of them. A new connector has one profile,
`default`; **+** adds more, up to 20.

- **One profile**: clients see no profiles at all, whatever its name, and a
  profile a client asks for is ignored.
- **More than one**: the directory lists them
  (draft-ietf-acme-profiles-03), each with a text such as "Valid for 90
  days, issued by Home CA", which has the name in the CA's certificate. A
  client asks for one by name, for instance with certbot's
  `--preferred-profile pq`. A name that is not offered is refused with
  `invalidProfile`.
- **The default** is for clients that name no profile, as most do. Exactly
  one profile is the default.
- **Open orders** keep the CA and lifetime their profile had when the client
  made them, also when the profile is changed or removed. Reject an order to
  stop that.
- **A CA that cannot issue** (expired, revoked, in the trash, its key not
  protected by the database) takes only its profiles out of the directory; the
  connector's page names them. If it is the default's, orders without a
  profile are refused: no other CA takes its place.

So one address can serve classic and post-quantum clients: a profile with an
ECDSA CA as the default, and one with an ML-DSA CA. Allow ML-DSA keys under
*Key requirements* for the latter.

Removing or renaming a profile, or giving it another CA or a shorter
lifetime, has clients [renew](#renewal) its certificates early.

CRL, OCSP and CA addresses that OpenKCA publishes are those of the CA that
signs. Addresses typed by hand into the certificate properties go into the
certificates of every profile; the form warns when the CAs differ.

### Renewal

A client that supports renewal information (ARI, RFC 9773), such as newer
versions of certbot, Caddy and lego, asks OpenKCA when to renew a certificate
and picks a moment in the window it is given. Other clients renew at the
time they are configured for.

- **Normally** the window starts after two thirds of the lifetime, or after
  half of it for certificates that live less than ten days. *Clients renew
  after* in a profile's tab sets another share, from 10 to 90 percent; it
  also applies to certificates issued before.
- **Within a day** clients are asked to renew when a profile gets another CA,
  when its lifetime becomes shorter than what a certificate has left, when it
  is removed or renamed, and when the CA or one above it is revoked. Undoing
  the change takes this back. Clients that chose no profile follow the
  default one, whatever its name; a client that chose one that is gone has to
  be configured for another.
- **At once** when the certificate itself is revoked.
- **By hand** with **Renew early** in the Options menu of the connector, for
  all certificates or those of a profile, or of an order, for its
  certificate. This cannot be taken back.

Except for a revoked certificate, clients are not asked early while the
profile's CA cannot issue. They ask about every 6 hours, more often for
certificates that live less than six days, so give a change that long to
reach them. An order's page shows the window, why it is early, and which
orders replace each other.

The certificates need the extension *Authority key identifier*, which is on
by default: clients name a certificate by it. The form warns when it is off.

### How clients prove a name

| Challenge     | What OpenKCA checks                                     | Wildcards | IP addresses |
| ------------- | ------------------------------------------------------- | --------- | ------------ |
| `http-01`     | a file on port 80 of the name                           | no        | yes          |
| `dns-01`      | a TXT record at `_acme-challenge.<name>`                | yes       | no           |
| `tls-alpn-01` | a special certificate on port 443 of the name           | no        | yes          |
| `dns-persist-01` (draft) | a TXT record that stays, [see below](#a-dns-record-that-stays) | yes | yes |

- **DNS servers.** *Use the system's DNS server* is on by default: the DNS
  server of the machine OpenKCA runs on (in a container, what the container
  uses) is asked first, then the ones in the list, preset to
  `8.8.8.8, 9.9.9.9, 1.1.1.1`, until one knows the name. Names the system's
  server does not know therefore reach those public servers, internal ones
  included; empty the list, or enter your own servers, to avoid that. With
  the switch off, only the list is asked, and the form warns when internal
  names are allowed but only public servers are listed.
- **Networks.** For `http-01` and `tls-alpn-01` OpenKCA connects to a host
  the client names. It never connects to loopback, link-local or multicast
  addresses unless they are listed under *Networks the checks may reach*;
  with a list, it connects to nothing else.
- **Repeated checks.** A failing check is repeated every 2 seconds for 15
  seconds. After that the authorization stays open, and 90 seconds later the
  next round begins, until the name is proven or the order expires (24
  hours). All three times can be changed. A client can also ask for the next
  round itself. How long it waits is up to the client: most give up after a
  minute or a few, and start a new order later. The order's page shows the
  latest 50 checks of each challenge with their time, the DNS servers asked
  and the addresses tried.
- **Pre-authorization.** A client can prove a name before it orders a
  certificate (`newAuthz`). For 24 hours (changeable) its new orders with
  exactly this name need no other check; wildcards cannot be proven this
  way. Most clients do not use it. Proofs made for an order are not reused:
  every order without a pre-authorization is checked afresh.

### A DNS record that stays

`dns-persist-01` proves a name with one TXT record that stays in DNS, instead
of a new one for every certificate. Clients then need no access to your DNS.
It follows draft-ietf-acme-dns-persist-04. The standard is not finished: a
later version may need other records, and records of draft 01 (with
`accounturi`) are refused. It is off until you tick it.

1. Enter *Names of this CA in DNS* in the connector, such as
   `ca.example.org`, and tick `dns-persist-01`.
2. Let the client register, for instance with a first try that fails.
3. Open its account's page, enter the host name and copy the record into
   your DNS:

```
_validation-persist.nas.example.org. IN TXT "ca.example.org; accountdigest=sha-256/…"
```

- **Any client can use it.** A new order looks for the record, for at most 5
  seconds. If it is there, the name is proven and the client has nothing to
  do; if not, the client gets the usual challenges.
- **Clients that know the challenge** can ask for it themselves, and can use
  the record of a domain above the name, if that has `policy=wildcard`. The
  record of a public suffix such as `co.uk` is refused.
- **Wildcards** need `policy=wildcard` in the record of their domain: tick
  *Also for wildcards* when you make it.
- **An end date** (`persistUntil`) stops new certificates after that day.
  Without one, delete the record. Certificates that are there stay valid, and
  a pre-authorization made with the record until it expires.
- **The record is bound** to the account's key and address. When the client
  changes its key, or reaches OpenKCA under another host name, a new record
  is needed. Set
  [`acme.base_url`](#behind-a-proxy) so that there is only one.

### Who may issue: CAA records

A domain can say in DNS which CAs may issue for it (RFC 8659):

```
example.org. IN CAA 0 issue "ca.example.org"
```

With *Check CAA records before issuing* a connector follows this. It looks up
each name right before it issues, then the domains above it, and the first
that has CAA records decides:

- **No records**: allowed.
- **Records that name this CA** by one of its *Names in DNS*: allowed.
  `issuewild` decides about wildcards, `accounturi` limits a record to one
  account, and `validationmethods` to certain challenges (RFC 8657).
- **Records that name only others**: refused, with the error `caa`. This also
  goes for orders accepted by hand.
- **No answer** from any DNS server: refused, with the error `dns`.

A refused order stays open, so that the client can try again once the record
is there. The order's page shows what was found. IP addresses have no CAA
records.

The check is off by default: many domains have records that name only a
public CA. Add one for this CA next to them; more than one is fine.

The DNS servers are those of the challenges, but here the first that answers
decides, also when it says that there are none. List one that knows your
internal names first. OpenKCA does not check DNSSEC itself; use servers you
trust.

### Terms of service

Every connector names terms of service: the web address you enter, or, if
the field is empty, the ones built in, at `https://<this server>/tos`. That
page needs no login. Its text is short and made for private use: what the
service is, that its certificates are trusted only where your CA is
installed, and that there is no warranty or liability. It is not legal
advice; enter the address of your own terms if you need others.

*Clients must accept the terms of service* is on by default: a client that
does not agree cannot register (certbot has `--agree-tos` for it, lego `-a`,
Caddy agrees by itself). Switched off, agreeing is optional. The account's
page shows whether the client did. Accounts that exist already are not asked
again.

### Accounts, orders and binding keys

The connector's page counts them and leads to them, as does its row menu:

- **Accounts**: every client registers one. A disabled account can do
  nothing until it is enabled again. Deleting one deletes its orders too;
  its certificates stay, and are revoked only if you ask for it. An
  account's page lists its pre-authorizations; deactivating one closes the
  open orders that use it. Account keys can be RSA from 2048 bits, ECDSA on
  P-256, P-384 or P-521, Ed25519, or post-quantum ML-DSA-44, -65 or -87
  (RFC 9964), if the client can make them. An existing account changes to
  another type with the client's key change. A certificate with an ML-DSA
  key can be revoked with that key, too.
- **Orders**: accept a pending order to issue without a proof (this is
  logged), reject it, or delete it.
- **Binding keys (EAB)**: with *Accounts need a binding key* on, a client
  registers only with a key ID and key you created. The key is shown once
  and is good for one account. Accounts registered before this was switched
  on are refused until they register again with a key.

Orders and expired pre-authorizations are deleted after 90 days, orders not
before their certificate has expired, and expired certificates go to the trash after 30 days. Both can be
changed or switched off for each connector.

A client address can make 600 requests per minute, far more than clients
need (about ten to twenty per certificate). Beyond that they are answered
with `rateLimited` and the time to wait. Behind a proxy that is not in
`general.trusted_proxies` all clients would share one address.

### Trusting OpenKCA's own HTTPS certificate

ACME clients refuse a server whose certificate they do not trust, and the
certificate OpenKCA creates for itself names only `localhost`. Give OpenKCA
one for its real host name first ([TLS certificate](#tls-certificate)), for
instance issued by your own CA, and let the clients trust that CA. The CA to
trust is the one of OpenKCA's web address, which need not be the one the
connector issues from.

### certbot

```sh
export REQUESTS_CA_BUNDLE=/etc/ssl/my-root-ca.pem   # only if the system does not trust it
certbot certonly --standalone --agree-tos -d nas.internal \
  --server https://ca.example.org/acme/<label>/directory \
  --eab-kid <key ID> --eab-hmac-key <key>           # only with binding keys
```

### Caddy

```
{
    acme_ca https://ca.example.org/acme/<label>/directory
    acme_ca_root /etc/ssl/my-root-ca.pem
    acme_eab {
        key_id  <key ID>
        mac_key <key>
    }
}

nas.internal {
    reverse_proxy 127.0.0.1:8080
}
```

Leave out `acme_ca_root` if the system trusts the CA, and `acme_eab` if the
connector does not ask for binding keys.

### Behind a proxy

ACME clients sign the address of every request, so OpenKCA must know the
address they use. It takes it from `Host`, which the proxy has to pass on
unchanged ([Behind a TLS proxy](#behind-a-tls-proxy)). If it cannot, set the
address:

```yaml
acme:
  base_url: https://ca.example.org
```

Then every connector is reached at this address only. A wrong address shows
as `unauthorized` or connection errors right after the client has read the
directory.

### Not supported

Validity dates chosen by the client. An order with such dates is refused.

### Connectors from earlier versions

ACME and EST connectors made before certificates were backdated start them
an hour earlier now. Set the minutes to 0 for the old behavior.

The CA and lifetime of an ACME connector become its profile `default`, which
clients do not notice; open orders go on. *Midnight* is not available for
ACME any more, and *No well-defined expiration* becomes 100 years, which end
with the CA.

Connectors made with 0.23 take on the defaults of the settings that are new:
the system's DNS server is asked first, new clients must accept the terms of
service, and checks are repeated for 15 seconds in rounds 90 seconds apart
(before: once for 60 seconds). A terms address and the DNS list stay as they
are, except that `system` in the list became the switch. Edit the connector
to change any of it.

## rpm package

The rpm package (see the [README](../README.md#get-it)) runs OpenKCA as the
`openkca` systemd service, under the `openkca` user:

| Path                              | What                                              |
| --------------------------------- | ------------------------------------------------- |
| `/var/lib/openkca/config.yaml`    | configuration, written by the setup wizard and kept on updates |
| `/var/lib/openkca/initial-password` | server password of an install up to 0.20 (root only) |
| `/var/lib/openkca/data/`          | data folder                                       |
| `/usr/share/doc/openkca/`         | `config.example.yaml` and these documents         |

Restart the service after changing the configuration:
`sudo systemctl restart openkca`. To change the ports or the
administrator's username or password, or to switch to plain HTTP behind a TLS proxy, run
`sudo openkca setup`, which finds `/var/lib/openkca/config.yaml` by itself and
offers to restart the service; a new password also deletes
`initial-password`. TLS files given to the service must be readable by the
`openkca` user and must not be under `/home` or `/root`
(`ProtectHome=yes`). The service may only write to `/var/lib/openkca`.

The first install writes no configuration: the service starts with the
[setup wizard](#first-start) on `https://<host>:9080/`, and
`sudo journalctl -u openkca | grep setup_token` shows the token it asks
for. Alternatively run `sudo -u openkca openkca setup` and restart the
service. The upgrade from 0.13.0 or earlier
moves `/etc/openkca/config.yaml` and `initial-password` to
`/var/lib/openkca`, drops its `data_dir` line and moves everything that was
in `/var/lib/openkca` (databases, `.openkca`, backups) into
`/var/lib/openkca/data/`. Its ports and HTTPS stay as they were. rpm then
keeps a changed `/etc/openkca/config.yaml` as `config.yaml.rpmsave`, which
can be deleted.

## Windows MSI

The MSI (`openkca_<version>_windows_amd64.msi` on the releases page)
installs OpenKCA as the `OpenKCA` Windows service. The first install asks
for HTTPS (clear the box for plain HTTP behind a TLS proxy), the TLS
certificate and key (PEM files, copied into the data folder; empty for a
self-issued certificate), the web UI and CRL ports and the
administrator's password; the username is `admin` and can be changed on the
Profile page.

| Path                                   | What                                       |
| -------------------------------------- | ------------------------------------------ |
| `C:\Program Files\OpenKCA\`            | `openkca.exe`, `config.example.yaml`, docs |
| `C:\ProgramData\OpenKCA\config.yaml`   | configuration, kept on updates             |
| `C:\ProgramData\OpenKCA\tls.crt`, `tls.key` | the certificate and key given at install |
| `C:\ProgramData\OpenKCA\data\`         | data folder                                |

`C:\ProgramData\OpenKCA` can be opened by SYSTEM and Administrators only,
and stays when OpenKCA is removed. The service logs to the Application
event log (source `OpenKCA`), restarts after a failure, and Windows
Firewall lets `openkca.exe` accept connections. To change the settings
later, run `openkca setup` in a terminal opened as Administrator
(`C:\Program Files\OpenKCA\openkca.exe setup`); it offers to restart the
service. Updates keep the configuration and skip the questions.

Silent install, for instance with HTTPS on port 9443:

```bat
msiexec /i openkca_X.Y.Z_windows_amd64.msi /qn OKCA_PASSWORD=... OKCA_HTTPS=1 OKCA_PORT=9443
```

Properties: `OKCA_HTTPS` (`1` for HTTPS; unset or `0`, the default: plain
HTTP), `OKCA_PORT` (`9080`), `OKCA_CRL_PORT` (`9081`, `0` = off), `OKCA_TLS_CERT` and `OKCA_TLS_KEY`
(full paths), `OKCA_PASSWORD` (at least 8 characters, no `"`, not ending
in `\`). The MSI is not code-signed, so SmartScreen asks before running it.

## Container

Every release is also published as the container image
`ghcr.io/mailsvb/openkca` (tags `X.Y.Z`, `X.Y` and `latest`, for
linux/amd64 and arm64). It is built on `scratch` and contains only the
static binary, an empty `/tmp` and the htmx license: no shell, no libc, no
CA bundle and no time zones (times are shown in UTC). OpenKCA runs as user
and group `1000` and keeps everything in the volume `/var/lib/openkca`:

| Path                                | What                                          |
| ----------------------------------- | --------------------------------------------- |
| `/var/lib/openkca/config.yaml`      | configuration, written by the setup wizard or `openkca setup` |
| `/var/lib/openkca/tls.crt`, `tls.key` | certificate and key copied by `setup --copy-tls` |
| `/var/lib/openkca/data/`            | data folder                                   |

Started on an empty volume, OpenKCA serves the [setup wizard](#first-start)
on port 9080; `docker logs openkca` shows the setup token it asks for. Instead, the configuration can be written with `setup` before
the first start; it finds `/var/lib/openkca/config.yaml` without
`--config`:

```sh
docker run --rm -it -v openkca:/var/lib/openkca ghcr.io/mailsvb/openkca setup

# the same without questions
printf '%s\n' "$PASSWORD" | docker run --rm -i -v openkca:/var/lib/openkca \
  ghcr.io/mailsvb/openkca setup --password-stdin
```

Keep the default ports inside the container and map other ones with `-p`.
Run it with a read-only root filesystem and no capabilities (the ports are
above 1024):

```sh
docker run -d --name openkca --restart unless-stopped \
  -p 9080:9080 -p 9081:9081 -v openkca:/var/lib/openkca \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
  ghcr.io/mailsvb/openkca:X.Y.Z
```

or with Compose:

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

Restart the container after changing the configuration
(`docker restart openkca`); `setup` runs in a container of its own on the
same volume. To edit `config.yaml` by hand, for instance to add
`databases` or `crl.base_urls`, use a bind mount or `docker cp`.

- **TLS certificate:** the self-issued certificate is made for `localhost`
  only. Mount your certificate and key into the setup container and copy
  them into the volume:
  `docker run --rm -v openkca:/var/lib/openkca -v "$PWD/tls:/tls:ro" ghcr.io/mailsvb/openkca setup --tls-cert /tls/cert.pem --tls-key /tls/key.pem --copy-tls`.
- **Behind a TLS proxy:** keep the default plain HTTP and list the proxy's
  address (on Docker networks, the network's range, e.g. `172.16.0.0/12`)
  in `trusted_proxies` ([Behind a TLS proxy](#behind-a-tls-proxy)).
- **Bind mounts** instead of the named volume must be writable by `1000`
  (`sudo chown 1000:1000 dir && chmod 700 dir`). Docker copies the
  ownership into a new named volume by itself.
- **Verify the image**: `gh attestation verify oci://ghcr.io/mailsvb/openkca:X.Y.Z --owner mailsvb`.
  This checks that the image was built by this repository's release workflow.

### Health check

`docker ps` shows the container as `healthy` or `unhealthy`: every 30
seconds the image runs `openkca healthcheck`, which requests `/healthz` from
the web UI, or from the setup wizard before there is an administrator. The
port and HTTP or HTTPS come from `config.yaml`, and any certificate is
accepted. `docker inspect -f '{{json .State.Health}}' openkca` shows why a
check failed.

- `/healthz` answers `200` and `ok` without a sign-in. It says only that the
  web server answers, nothing about the databases.
- Docker only marks the container as unhealthy; it does not restart it.
- Kubernetes ignores the image's health check; point an `httpGet` probe at
  `/healthz` there.
- After a change of `listen` or `https`, the check fails until the container
  is restarted.
- With a configuration file of another name (`serve --config FILE`), give
  the check the same one, in Compose:

  ```yaml
  healthcheck:
    test: ["CMD", "/usr/bin/openkca", "healthcheck", "--config", "FILE"]
  ```

## Audit log

The audit logs need no configuration. A syslog server can get a copy of
every event of every database and of the server:

```yaml
audit:
  syslog: tls://syslog.example.org
  syslog_ca: syslog-ca.pem
```

| `audit` key | Default | Meaning |
| ----------- | ------- | ------- |
| `syslog`    |         | `udp://host[:514]`, `tcp://host[:514]` or `tls://host[:6514]`; empty = none |
| `syslog_ca` |         | for `tls://`: a PEM file with the CA certificates that the syslog server's certificate is checked against, relative to the configuration file; empty = the system's |

Messages follow RFC 5424: facility 13 (log audit), severity notice, or
warning for a failure, the action as the message ID and the event as JSON:

```
<109>1 2026-12-28T14:09:01.123456Z ca1 openkca 812 cert.revoke - {"log":"homelab","id":412,"at":"…","action":"cert.revoke","category":"certs","outcome":"success","actor":"passkey \"MacBook\"","client":"192.0.2.10","item":37,"item_uuid":"…","item_name":"nas","detail":"serial 1F…, reason 1","data":{"reason":1,"reason_name":"keyCompromise","serial":"1F…"},"hash":"…","seal":"…"}
```

`log` is the database's name, or `(server)`. `id` counts up by one in each
log, so a gap at the receiver is an event that did not arrive. TCP and TLS
frame messages with their length (RFC 6587, RFC 5425). While the server
cannot be reached, up to 4096 events wait in memory and are sent later;
after that, and when OpenKCA stops before they are sent, events are only in
the audit log. UDP is neither encrypted nor reliable. Clients never wait for
the syslog server.

## Data folder

```
/srv/openkca/
├── ca-root.okca           OpenKCA databases, listed on the login page
├── ca-root.okca.lock      lock held while OpenKCA has the database open
├── old-ca.xdb            an XCA database, imported (and deleted) at its first login
└── .openkca/               server state (never listed)
    ├── tls.crt, tls.key  self-issued certificate
    ├── audit.db          the server's audit log
    └── backup/           <name>.<yyyyMMddHHmmss>.okca
/srv/openkca/ca/<database>/<authority ID>/   per-CA folder:
    ca.crt, crl.der                       published CA certificate and newest CRL
```

A backup is written right after an import, before a database of an
older schema is upgraded on opening, and before every
change that rewrites a whole database (replacing the data key),
using SQLite's `VACUUM INTO`, which copies within one read transaction.
How many are kept is a database option: at most 10 and none older than
90 days by default (the newest always stays). After a password change,
the removal of an unlock method, a new backup code or a new data key
every older backup is deleted, since they still open with what was
replaced, and a new one is written.

Two OpenKCA processes cannot open the same database (`flock` on the `.lock`
file); a database kept open in the background holds its lock as long as
OpenKCA runs.
