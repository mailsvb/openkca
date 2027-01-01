# Configuration guide

[← Back to README](../README.md)

Everything you can set in `config.yaml`, in the order you are likely to need
it. Installing OpenKCA and the first start are in the
[installation guide](INSTALLATION.md).

Contents:

1. [The basics](#the-basics)
2. [HTTPS: choose a way](#https-choose-a-way)
3. [HTTPS with your own certificate](#https-with-your-own-certificate)
4. [Behind a TLS proxy](#behind-a-tls-proxy)
5. [TLS versions and cipher suites](#tls-versions-and-cipher-suites)
6. [Logins, sessions and passkeys](#logins-sessions-and-passkeys)
7. [Databases in the background](#databases-in-the-background)
8. [CRL publishing](#crl-publishing)
9. [OCSP](#ocsp)
10. [EST and ACME](#est-and-acme)
11. [Audit log](#audit-log)
12. [All settings](#all-settings)
13. [When something does not work](#when-something-does-not-work)

## The basics

`config.yaml` is in the container's volume as `/var/lib/openkca/config.yaml`,
or next to the executable. The setup wizard writes it for you. This is a complete file for a home network:

```yaml
general:
  listen: ":9080"          # the web UI, EST and ACME
  https: true

crl:
  listen: ":9081"          # CRLs, CA certificates and OCSP
  base_urls:
    - http://pki.internal:9081

databases:
  - name: Home Lab CA
    path: homelab.okca
```

- **Restart OpenKCA after a change.** Only the content of certificate files
  and database passwords is read again without one.
- **Every setting is optional.** What you leave out has a default, listed
  under [All settings](#all-settings).
- **Mistakes stop OpenKCA** with a message that names the setting. That
  includes unknown names, so a typing error cannot go unnoticed.
- **Paths** are relative to the folder of `config.yaml`; those of databases to
  its folder `data`.
- **Keep the file private** (`chmod 600`) once it holds a password. OpenKCA
  warns at the start otherwise.

`config.example.yaml` has all settings with a short comment, to copy from.

## HTTPS: choose a way

```mermaid
flowchart TD
    A{Is a reverse proxy<br/>in front of OpenKCA?} -- "Yes, it does HTTPS" --> P["https: false<br/>and trusted_proxies"]
    A -- No --> B{Do others use it, or<br/>EST and ACME clients?}
    B -- "No, only you" --> S["https: true<br/>self-issued certificate"]
    B -- Yes --> C["https: true<br/>your own certificate"]
```

| Way | Settings | Good to know |
| --- | --- | --- |
| Self-issued certificate | `https: true` | made for `localhost` only, so browsers on other machines warn; renewed by itself |
| [Your own certificate](#https-with-your-own-certificate) | and `tls_cert` | needed for EST and ACME without a proxy |
| [Behind a TLS proxy](#behind-a-tls-proxy) | `https: false`, `trusted_proxies` | the proxy has the certificate |

> [!CAUTION]
> With `https: false` and no proxy, passwords and sessions travel in clear
> text. Do that only on `localhost` or a network you trust. The login page
> warns about it.

## HTTPS with your own certificate

Create a **TLS server** certificate for the name of the machine, for instance
with OpenKCA itself, and export it with its key as PKCS#12:

```yaml
general:
  https: true
  tls_cert: web.p12
  tls_cert_pw: "the password of the file"
```

With PEM files:

```yaml
general:
  https: true
  tls_cert: web.crt
  tls_key: web.key
  tls_ca: intermediate.pem     # if a CA is between yours and the root
```

| Setting | What it is for |
| --- | --- |
| `tls_cert` | the certificate, PEM or PKCS#12. CAs in between can be in it, too |
| `tls_key` | the private key, unless it is in `tls_cert` |
| `tls_ca` | CAs in between, PEM or PKCS#12. OpenKCA sorts them and leaves out root CAs |
| `tls_cert_pw`, `tls_key_pw`, `tls_ca_pw` | the passwords of these files |
| `tls_cert_pw_file`, … | a file that holds the password instead, such as a mounted secret |

**To renew it, replace the file.** OpenKCA reads it within a minute, without a
restart. If the new one is faulty, the old one stays in use and the log says
why.

**At the start OpenKCA checks the files:**

| Problem | What happens |
| --- | --- |
| a file is missing, a password is wrong, or the key belongs to another certificate | OpenKCA stops with an error. It never falls back to plain HTTP or the self-issued certificate |
| the certificate has expired, has no name, is not for servers, or `tls_ca` did not issue it | OpenKCA starts and logs a warning: clients will refuse it |

A CA alone is no certificate for HTTPS: OpenKCA does not issue one for itself,
and ignores private keys in `tls_ca`.

### Post-quantum certificate

OpenKCA can have a second certificate with an ML-DSA key, at the same address
and port. Clients say what they can check when they connect: those that know
ML-DSA get this one, all others get `tls_cert`.

The encryption itself is already safe against quantum computers with current
clients. This certificate also protects against someone who can forge classic
signatures.

```yaml
general:
  https: true
  tls_cert: web.p12
  tls_cert_pw: "…"
  tls_ca: classic-root.pem     # lets OpenKCA check the cross certificate
  tls_pqc_cert: web-pqc.p12
  tls_pqc_cert_pw: "…"
  tls_pqc_ca: cross.pem        # and CAs in between, if there are any
```

**The cross certificate** in `tls_pqc_ca` is important. Chrome, curl and
others can check ML-DSA, but may trust only your classic root CA. They would
refuse the connection. The cross certificate says that your classic root
trusts the ML-DSA root, and OpenKCA sends it along. To make it:

1. Open the ML-DSA root CA and choose **Similar certificate**.
2. Set **Signed by** to the classic root CA, and **Key** to *Existing key*,
   that of the ML-DSA root. Leave the subject as it is and turn on *Authority
   key identifier*.
3. Create it, and export it as PEM.

> [!NOTE]
> If something is wrong with these files, OpenKCA uses only `tls_cert` and
> logs why. It never stops because of them. `tls_pqc_without_cross: true` uses
> the certificate without a cross certificate; do that only if every client
> trusts the ML-DSA CA.

## Behind a TLS proxy

The proxy (nginx, Caddy, Traefik, a Cloudflare Tunnel, …) has the certificate
and passes requests on over plain HTTP:

```yaml
general:
  listen: "127.0.0.1:9080"       # only the proxy on this machine reaches it
  https: false
  trusted_proxies: ["127.0.0.1"]
```

`trusted_proxies` are addresses or ranges such as `10.0.0.0/8`. OpenKCA
believes only them when they say who the client is. If you leave it out, all
clients look like one: the failed logins of one lock out everybody for a
minute, and connectors refuse to work.

The proxy has to pass on three headers:

| Header | Value | Without it |
| --- | --- | --- |
| `Host` | the name the client used, with its port if it is not the default | ACME fails, and pages show wrong addresses |
| `X-Forwarded-Proto` | `https` | connectors refuse the request as unencrypted |
| `X-Forwarded-For` | the client's address | every client has the proxy's address |

| Proxy | What to do |
| --- | --- |
| Caddy, Traefik | nothing, they send all three |
| nginx | the lines below |
| Apache | `ProxyPreserveHost On`, and the other two headers |

```nginx
location / {
    proxy_set_header Host $http_host;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_pass http://127.0.0.1:9080;
}
```

OpenKCA takes the rightmost address in `X-Forwarded-For` that is not a trusted
proxy, and does not read `X-Forwarded-Host`.

### Cloudflare

Cloudflare sends the three headers. In addition:

- **`trusted_proxies`**: for a tunnel, the address of `cloudflared`
  (`127.0.0.1`, or that of its container). For a proxied DNS record,
  [Cloudflare's addresses](https://www.cloudflare.com/ips/).
- **Tunnel:** leave the setting `httpHostHeader` empty, as it replaces `Host`.
- **Exceptions:** exclude `/.well-known/est/`, `/acme/` and `/tos` from
  Cloudflare Access and bot checks, and `/acme/` from caching. EST and ACME
  clients are no browsers and cannot pass them.
- **ACME checks** go straight from OpenKCA to the host. A name that Cloudflare
  proxies cannot use `tls-alpn-01`; take `http-01` or `dns-01`.
- **EST re-enrollment** needs the client's certificate, which Cloudflare does
  not pass on. Let those clients use [`est.listen`](CONNECTORS.md#re-enrollment).

## TLS versions and cipher suites

The defaults suit most networks: TLS 1.2 and 1.3 with the safe cipher suites,
and post-quantum key exchange with every client that can do it. If you need it
stricter:

```yaml
general:
  tls_min_version: "1.3"
  tls_key_exchange: [X25519MLKEM768, SecP384r1MLKEM1024, P-384]
```

These settings apply to the web UI, EST, ACME and the setup wizard. Behind a
TLS proxy, set them there instead.

### `tls_min_version`

| Value | Who can connect |
| --- | --- |
| `"1.2"` (default) | practically everyone |
| `"1.3"` | browsers and programs since about 2019; not some older devices, which often use EST |

### `tls_key_exchange`

How client and server agree on the key of a connection. This decides whether
recorded traffic stays secret once there are quantum computers.

| Name | Post-quantum | Remark |
| --- | :---: | --- |
| `X25519MLKEM768` | ✓ | what current browsers use |
| `SecP256r1MLKEM768` | ✓ | |
| `SecP384r1MLKEM1024` | ✓ | the strongest of the mixed ones |
| `MLKEM1024` | ✓ | without a classic part; off by default, few clients know it |
| `X25519`, `P-256` | – | 256-bit curves, which NIST has [deprecated](https://csrc.nist.gov/News/2026/accelerating-cryptographic-algorithm-transition) |
| `P-384`, `P-521` | – | for clients without post-quantum support |

The order does not matter: OpenKCA takes the best one that the client knows,
post-quantum first. Left out, all but `MLKEM1024` are allowed.

> [!WARNING]
> **With post-quantum names only**, clients without them cannot connect, and
> TLS 1.2 is off. That also shuts out certbot and other programs with an
> OpenSSL older than 3.5, which many Linux systems still have. Check that your
> browser and your clients can connect before you rely on it.

### `tls_cipher_suites`

> [!NOTE]
> This list is for **TLS 1.2 only**. The three suites of TLS 1.3 are all safe
> and always on; the programming language OpenKCA is written in does not let
> them be chosen. OpenKCA therefore refuses the list together with
> `tls_min_version: "1.3"`, where it would do nothing.

```yaml
general:
  tls_cipher_suites:
    - TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
    - TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
```

| Names | For a certificate with | Remark |
| --- | --- | --- |
| `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`<br>`TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`<br>`TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256` | ECDSA or Ed25519 key | recommended |
| `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`<br>`TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`<br>`TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256` | RSA key | recommended |
| `TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA`<br>`TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA` | ECDSA or Ed25519 key | only for very old devices |
| `TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA`<br>`TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA` | RSA key | only for very old devices |

- **At least one has to fit** the key of `tls_cert`. The self-issued
  certificate has an ECDSA key. Otherwise OpenKCA stops and says so.
- **Insecure ones** are refused, also by name.
- **The order does not matter.** OpenKCA prefers the fastest safe one.
- With a list, clients with TLS 1.2 get HTTP/1.1 instead of HTTP/2.

### See what a client gets

```sh
openssl s_client -connect ca.internal:9080 </dev/null 2>/dev/null |
  grep -E 'Protocol|Cipher is|group|Temp Key'
```

## Logins, sessions and passkeys

```yaml
general:
  idle_timeout: 30m
  max_session: 12h
  webauthn:
    rp_id: ca.example.org
```

| Setting | Default | What it does |
| --- | --- | --- |
| `idle_timeout` | `30m` | signs out after this time without use, at least `1m` |
| `max_session` | `12h` | signs out after this time in any case, at least `5m` |
| `device_bound_sessions` | `true` | ties a login to its device in browsers that can, so that a stolen cookie is of no use |

**Passkeys and security keys** work when `webauthn.rp_id` is set. They then
open databases and sign you in to OpenKCA; add them under **Unlock methods**
and on your **Profile** page.

| Setting below `webauthn` | Default | What it does |
| --- | --- | --- |
| `rp_id` | | the host name you open OpenKCA with. Not an IP address |
| `rp_name` | `OpenKCA` | the name your device shows |
| `open_databases` | `true` | a passkey that signs you in also opens the databases that allow it |
| `origins` | `https://<rp_id>`, also with the port of `listen` | other addresses on this name or below it |

> [!IMPORTANT]
> Passkeys are bound to `rp_id`. If you change it, or open OpenKCA under
> another name, they stop working. Keep a password or the backup code for
> every database and for your login. An administrator without either needs
> `openkca set-password`.

Browsers also refuse passkeys on a page with a certificate warning, so the
browser has to trust OpenKCA's certificate.

## Databases in the background

OpenKCA finds all databases in the folder `data` by itself. An entry in
`config.yaml` is for two things: a nicer name, and to keep a database **open
in the background**, which these need:

- EST and ACME connectors
- CRLs that are signed automatically
- OCSP answers

**The easy way is the web UI.** Open the database and choose **Unlock methods
→ Create → Background**. It works at once, without a restart. OpenKCA makes a
random secret and writes the entry for you:

```yaml
databases:
  - name: Home Lab CA
    path: homelab.okca
    password: "okca-bg1:…"
```

This secret opens the database only in the background. Nobody can sign in with
it, and you still need your own unlock method in the web UI.

| Setting | Meaning |
| --- | --- |
| `name` | the name in the web UI, unique |
| `path` | the `.okca` file in the folder `data` or a folder below it |
| `password` | the secret, or one of the database's passwords |
| `password_file` | a file that holds it instead |
| `type` | `file`, the only one; can be left out |

> [!CAUTION]
> Whoever can read this secret and the database can use its CAs. Set it only
> where you need it, and keep `config.yaml` private.

**To stop it**, choose **Stop background** on the Unlock methods page. That
takes the secret out of the file, closes the database in the background and
stops its connectors and automatic CRLs. People who have the database open
stay signed in.

**If a database cannot be opened**, OpenKCA starts all the same. The start
page says why, and OpenKCA tries again, at least every 5 minutes. It reads the
file anew each time, so a corrected password needs no restart. A secret that
no longer fits, for instance after you restored a backup, is replaced by
creating the Background method again.

### The secret in a file of its own

For a configuration that is read-only or not secret, such as with Docker
secrets or in Kubernetes:

```yaml
databases:
  - name: Home Lab CA
    path: homelab.okca
    password_file: /run/secrets/homelab
```

With the executable in a systemd service of your own, the path
`${CREDENTIALS_DIRECTORY}/homelab` reads a credential that the unit loads
with `LoadCredential=homelab:/etc/openkca/homelab.secret`.

OpenKCA never writes such a file. Give the database a password of its own for
this (**Create → Password**), so that you can replace it alone. To turn the
background off, take the line out.

### Details

- **A password typed in by hand** cannot be changed or removed in the web UI
  while the database is open in the background. The data key cannot be
  replaced then either.
- **Writing `config.yaml`**, OpenKCA keeps your comments, layout and the
  owner, and sets the mode `0600`. It writes a new file and swaps it in, so a
  crash cannot damage it. A single file mounted into a container is written in
  place and restored if that fails.
- **Configured databases** are first on the login page, also while the file is
  missing. Their names are taken for new and uploaded databases.
- **XCA databases** (`.xdb`) cannot be configured. Open one once in the web UI
  to convert it.
- The Unlock methods page shows when the background work last ran and what it
  could not do.

## CRL publishing

A CRL is the list of revoked certificates of a CA. OpenKCA publishes the CRLs
and certificates of all CAs over plain HTTP, also for databases that are
closed:

```yaml
crl:
  listen: ":9081"                  # "" turns it off
  base_urls:
    - http://pki.internal:9081     # the address most clients reach comes first
    - http://pki.example.org
```

> [!IMPORTANT]
> `base_urls` are written into every new certificate and cannot be changed
> there later. Choose a name that will last, not an IP address.

| Address | Content |
| --- | --- |
| `<base URL>/<authority ID>.crl` | the newest CRL |
| `<base URL>/<authority ID>.crt` | the CA certificate, DER |
| `<base URL>/<authority ID>.pem` | the CA certificate, PEM |
| `<base URL>/ocsp` | [OCSP](#ocsp) |

The CA's page lists its addresses. The authority ID stays the same when you
rename a CA or renew it with the same key. A CA in the trash is still served.

**Why not HTTPS?** To check the certificate of an HTTPS address, a client may
need that very list. CRLs are signed, so nobody can change them on the way.

**In certificates.** With base URLs, the boxes *CRL distribution point*, *CA
issuer (AIA)* and *OCSP responder (AIA)* appear when you create a certificate,
ticked already. Renewing with them ticked replaces old addresses by the
current ones. Addresses you type yourself are added after them. Self-signed
certificates and requests never get any.

**Behind a proxy on port 80** the base URLs need no port. They may have a path
such as `http://host/pki`.

### Automatic CRLs

In a database that is [open in the background](#databases-in-the-background),
OpenKCA signs a new CRL after every revocation and once half of the validity
has passed. CAs whose key has a password of its own, and those of other
databases, are signed by hand with **Re-sign CRL now** or **Generate CRL…** on
the CA's page.

| CA | A CRL is valid for |
| --- | --- |
| new root CA | 180 days |
| new subordinate CA | 7 days |

Both are database options, and each CA's page has its own value. Clients keep a
CRL until it ends, so a revocation may reach them only then: keep the time
short for CAs that issue certificates for servers and people.

**OpenKCA watches the CRLs**, every hour. It warns in the log and on the
databases page when 80 % of the validity has passed, and reports an error once
it is over. An expired CRL makes many clients refuse all certificates of the
CA.

**What is on it:** every revoked certificate that is in the database or its
trash, until 30 days after it expired. A certificate that you purge from the
trash stays listed until then. Revocations without a known certificate, from
old versions, are kept but not published.

## OCSP

With OCSP a client asks about one certificate instead of fetching the whole
list. It works by itself for databases that are
[open in the background](#databases-in-the-background), at `/ocsp` below the
base URLs. The CA's page says whether requests are answered, and what is
missing if not.

```sh
openssl ocsp -issuer ca.pem -CAfile root.pem -cert server.pem \
  -url http://pki.internal:9081/ocsp
```

| Answer | When |
| --- | --- |
| `good` | the CA issued the certificate, and it is not revoked |
| `revoked` | with date and reason |
| `unknown` | the database does not know the serial number. *CA properties* can change this to `revoked`, no answer, or OCSP off |
| `unauthorized` | the database is not open in the background |

- **How fast:** a revocation counts within moments. An answer may be used for
  12 hours, so that servers which staple it get over an outage. HTTP caches
  keep one for 5 minutes.
- **The CA's key is not used for the answers.** Each CA has a certificate for
  that, valid for 30 days and replaced after 15. The audit log records it. If
  the CA's key has a password of its own, make one with **Issue OCSP
  responder** on its page; it is valid for a year, and OpenKCA reminds you
  after 80 % of it.
- **Existing connectors and templates** do not write the address into
  certificates until you tick *OCSP responder (AIA)* there once. Certificates
  get it when they are renewed.
- **Behind a proxy**, pass on `/ocsp` and everything below it unchanged, over
  plain HTTP. nginx needs `merge_slashes off;`, as the address may contain
  `//`.
- Technically: RFC 6960, POST and GET, issuer hashes from SHA-1 to SHA-512,
  up to 50 certificates per request, a nonce of up to 128 bytes. Single
  requests are not in the audit log.

## EST and ACME

Connectors are made in the web UI. `config.yaml` has only what concerns the
whole server:

```yaml
est:
  listen: ":9443"
acme:
  base_url: https://ca.example.org
```

| Setting | When you need it |
| --- | --- |
| `est.listen` | EST clients are to renew with their current certificate, and there is no proxy. It uses `tls_cert` |
| `est.client_cert_header` | the same with a proxy: the header in which it passes the client's certificate |
| `acme.base_url` | a proxy changes the host name, or ACME clients reach OpenKCA under several names |

The [ACME guide](ACME.md) explains ACME step by step, and
[Connectors](CONNECTORS.md) has the details of both.

## Audit log

Every database and the server have an audit log; nothing needs to be set. You
can send a copy of every event to a syslog server, which also shows if someone
replaced a whole log by an older one:

```yaml
audit:
  syslog: tls://syslog.internal
  syslog_ca: syslog-ca.pem
```

| Address | Port if you give none | |
| --- | --- | --- |
| `tls://host` | 6514 | recommended |
| `tcp://host` | 514 | not encrypted |
| `udp://host` | 514 | not encrypted, and events can get lost |

`syslog_ca` is a PEM file with the CA of the syslog server; without it, the
system's list counts.

**If the server cannot be reached**, up to 4096 events wait in memory. After
that, or when OpenKCA stops, they are only in the audit log. Nobody has to wait
for the syslog server.

**The format** is RFC 5424 with facility 13. The event is JSON:

```
<109>1 2026-12-28T14:09:01.123456Z ca1 openkca 812 cert.revoke - {"log":"homelab","id":412,"at":"…","action":"cert.revoke","category":"certs","outcome":"success","actor":"passkey \"MacBook\"","client":"192.0.2.10","item":37,"item_uuid":"…","item_name":"nas","detail":"serial 1F…, reason 1","data":{"reason":1,"reason_name":"keyCompromise","serial":"1F…"},"hash":"…","seal":"…"}
```

`log` is the database, or `(server)`. `id` counts up by one in each log, so a
gap means that an event is missing. The severity is notice, or warning for a
failure. TCP and TLS messages begin with their length (RFC 6587, RFC 5425).

## All settings

### `general`

| Setting | Default | Meaning |
| --- | --- | --- |
| `listen` | `":9080"` | address and port of the web UI, EST and ACME |
| `https` | `false` | `true` for HTTPS; the wizard suggests `true` |
| `tls_cert`, `tls_key`, `tls_ca` | self-issued | [your own certificate](#https-with-your-own-certificate) |
| `tls_cert_pw`, `tls_key_pw`, `tls_ca_pw` | | their passwords, or `…_pw_file` |
| `tls_pqc_cert`, `tls_pqc_key`, `tls_pqc_ca` | | a [post-quantum certificate](#post-quantum-certificate), with `…_pw` and `…_pw_file`, too |
| `tls_pqc_without_cross` | `false` | use it without a cross certificate |
| `tls_min_version` | `"1.2"` | [oldest TLS version](#tls_min_version) |
| `tls_key_exchange` | all but `MLKEM1024` | [key exchanges](#tls_key_exchange) |
| `tls_cipher_suites` | the safe ones | [cipher suites of TLS 1.2](#tls_cipher_suites) |
| `trusted_proxies` | none | [proxies](#behind-a-tls-proxy) OpenKCA believes |
| `idle_timeout` | `30m` | [end of a session](#logins-sessions-and-passkeys) without use |
| `max_session` | `12h` | end of a session in any case |
| `device_bound_sessions` | `true` | tie logins to their device |
| `max_upload_mb` | `256` | largest file to upload, in MB |
| `webauthn` | | [passkeys and security keys](#logins-sessions-and-passkeys) |

### The others

| Setting | Default | Meaning |
| --- | --- | --- |
| `crl.listen` | `":9081"` | plain HTTP for [CRLs](#crl-publishing) and [OCSP](#ocsp), `""` turns it off |
| `crl.base_urls` | none | `http://` addresses written into certificates |
| `est.listen` | none | extra HTTPS address for [EST](#est-and-acme) |
| `est.client_cert_header` | none | header with the client's certificate |
| `acme.base_url` | the name in each request | address of [ACME](#est-and-acme) |
| `audit.syslog`, `audit.syslog_ca` | none | [syslog server](#audit-log) |
| `databases` | none | [databases](#databases-in-the-background) with a name or in the background |

`general.data_dir` is from old versions. It is ignored with a warning, as the
data folder is always `data` next to `config.yaml`.

## When something does not work

OpenKCA says at the start what is wrong: with `docker logs openkca`, or on the
console.

| What you see | What to do |
| --- | --- |
| `field … not found` | a typing error, or the setting is in the wrong section |
| `general.tls_cert: …` | see [the checks](#https-with-your-own-certificate); the message names the file and the reason |
| `tls_cipher_suites: none of them works with the certificate` | add a suite for the kind of key your certificate has |
| `tls_cipher_suites is for TLS 1.2 only` | remove it, or allow TLS 1.2 |
| The browser cannot connect after a change of the TLS settings | allow more: take out `tls_key_exchange` and `tls_min_version`, and restart |
| The browser warns about the certificate | it is self-issued, for another name, or your root CA is missing on the device |
| One failed login locks everybody out | add the proxy to [`trusted_proxies`](#behind-a-tls-proxy) |
| Connectors answer with 403 | the same. The connector's page, opened through the proxy, says what to change |
| A connector is *Inactive: the database is not open in the background* | [open it in the background](#databases-in-the-background) |
| No CRL addresses in new certificates | set `crl.base_urls` |
| A passkey no longer works | `rp_id` or the host name changed |
