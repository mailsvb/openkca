# Connectors: EST and ACME

[← Back to README](../README.md)

With a connector, devices and services get certificates from one of your CAs
by themselves. This is the reference for both kinds. If ACME is new to you,
start with the [ACME guide](ACME.md).

Contents:

1. [EST or ACME?](#est-or-acme)
2. [What both have in common](#what-both-have-in-common)
3. [EST](#est): operations, a quick test, re-enrollment
4. [ACME](#acme): profiles, renewal, challenges, CAA, accounts and orders
5. [Connectors from earlier versions](#connectors-from-earlier-versions)

## EST or ACME?

| | EST | ACME |
| --- | --- | --- |
| Typical clients | network devices, printers, Wi-Fi and VPN clients | web servers, proxies, Kubernetes |
| A client proves itself | with a user name and password, later with its certificate | by showing that it controls the name |
| Names | whatever your rules allow | host names and IP addresses |
| Address | `/.well-known/est/<label>/` | `/acme/<label>/directory` |
| Standard | RFC 7030 | RFC 8555 |

## What both have in common

**Create one** on the database's **Connectors** tab. The (i) next to each
section of the form explains its fields.

**A connector works only when** all of this is true; its page says what is
missing:

- The database is [open in the background](CONFIGURATION.md#databases-in-the-background).
- The CA is valid and not revoked, nor is a CA above it. Its key is protected
  by the database, not by a password of its own.
- No other database has a connector with the same label.
- The request comes over HTTPS, or through a
  [trusted proxy](CONFIGURATION.md#behind-a-tls-proxy) that does HTTPS.

### Keys

These keys are allowed in new connectors. Change them under *Key
requirements*:

| Key | Allowed from the start |
| --- | --- |
| RSA | from 3072 bits |
| ECDSA | P-256, P-384 |
| ML-DSA | ML-DSA-44, -65, -87 |
| Ed25519, Ed448, other curves | no |
| SLH-DSA, composite ML-DSA | no; shown in expert mode |

> [!NOTE]
> **Devices with RSA 2048** are refused by new connectors. Give them a larger
> key, or set the smallest size to 2048. [Clients with RSA
> keys](ACME.md#clients-with-rsa-keys) says how to do that for cert-manager and
> certbot.

P-256 is allowed because most clients use it unless told otherwise. NIST has
[deprecated it](https://csrc.nist.gov/News/2026/accelerating-cryptographic-algorithm-transition),
so take P-384 or ML-DSA where you can choose.

**A CA with a weak key** (RSA below 3072 bits, Ed25519, or a curve such as
P-256) is marked in the form and on the connector's page. It keeps working.

### Blocked keys

A key that may be compromised gets no certificates any more. This counts for
the whole database: EST and ACME connectors, the web UI, renewals, and the
keys of ACME accounts. The message tells the client to make a new key.

**A key is blocked**

- automatically, when a certificate with it is revoked with the reason *Key
  compromise* or *CA compromise*, in the web UI, by an ACME client, or in a CRL
  you import;
- by hand, with **Block key** in the menu of a certificate or key.
  Certificates stay valid then, unless you tick the box to revoke them.

**The list** is under *Blocked keys* on the Keys and Certificates pages. It
shows when and why a key was blocked and which certificates have it. It
outlives them: a key stays blocked when its certificates are deleted.

**A CA whose key is blocked** issues nothing, and its connectors become
inactive. It still signs CRLs and the certificate of its OCSP responder, so that
others learn what is revoked.

**To unblock a key**, open it in the list. Undoing the revocation that blocked
it does the same. Both blocking and unblocking are in the audit log.

> [!NOTE]
> The update to this version blocks the keys of all certificates already
> revoked as compromised.

### Certificates

- **They start an hour before they are issued**, so that devices whose clocks
  are behind accept them at once. Their length counts from there. It is never
  more than half the lifetime, or before the CA's own start. In expert mode you
  can change the minutes, from 0 to 1440.
- **They are stored** like any other, without a private key, and linked to
  their connector.
- **The audit log** has every certificate and every refusal.

## EST

A connector has a user name and a password. If you save it without a
password, OpenKCA makes one and shows it once; when you edit it, an empty
field keeps the current one. Your rules decide about the subject, the names
and the properties of the certificates. You can also add fixed names to every
certificate, and have the common name and e-mail address copied as names.

| Operation | Method | The client shows | It gets |
| --- | --- | --- | --- |
| `cacerts` | GET | nothing | the CA and those above it |
| `csrattrs` | GET | nothing | the key types it may use |
| `simpleenroll` | POST | user name and password | a certificate |
| `simplereenroll` | POST | its current certificate | a renewed certificate |

`serverkeygen` and `fullcmc` are not supported. A request (PKCS#10, base64 or
DER) that breaks a rule is refused with 403 and the reasons as text.

### A quick test

```sh
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout key.pem \
  -subj /CN=device1.internal -outform DER | base64 > csr.b64
curl -u est:<password> -H 'Content-Type: application/pkcs10' --data-binary @csr.b64 \
  https://ca.internal:9080/.well-known/est/<label>/simpleenroll |
  base64 -d | openssl pkcs7 -inform DER -print_certs
```

### Re-enrollment

To renew, a client shows its current certificate instead of the password. The
web UI's address never asks for one, as browsers would then show a dialog.
Choose one of these:

**Without a proxy**, give EST an extra HTTPS address. It serves only EST and
uses the web UI's certificate:

```yaml
est:
  listen: ":9443"
```

**With a proxy**, let it pass the certificate on in a header. Only proxies in
`trusted_proxies` are believed:

```yaml
est:
  client_cert_header: X-SSL-Client-Cert
```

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

## ACME

An ACME connector is a server for one CA, or for several with
[profiles](#profiles). Clients need its **directory**:

```
https://<this server>/acme/<label>/directory
```

A new one suits a home network: names under `.internal` and `.local`,
wildcards, private IP addresses, certificates valid for 90 days. For other
names change *DNS patterns*. [`est.listen`](#re-enrollment) does not serve
ACME. Validity dates chosen by the client are not supported: an order with
such dates is refused.

The [ACME guide](ACME.md#set-up-your-clients) has working examples for
certbot, Caddy, Traefik, acme.sh, lego and cert-manager.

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
ECDSA CA as the default, and one with an ML-DSA CA. New connectors allow
ML-DSA keys; for older ones tick them under *Key requirements*.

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
  registers only with a key ID and key you created. Accounts registered
  before this was switched on are refused until they register again with a
  key.

A binding key can have a last day, a number of accounts, allowed names and
allowed profiles; the [ACME guide](ACME.md#only-clients-you-invited) explains
them. In detail:

- **Accounts count when they register**, also if they are deleted later. When
  the last one has registered, the key is erased and can register no more, so
  its number of accounts cannot be raised; create another key.
- **Names and profiles are checked with every new order** and, for names, with
  every pre-authorization. Open orders keep what they were started with. They are
  checked also when *Accounts need a binding key* is off again.
- **With a single allowed profile**, clients that ask for none get that one.
  With several, they get the connector's default, or have to ask for one if the
  default is not among them.
- **Revoking a key** blocks it and its accounts and ends their open orders. Such
  an account cannot be enabled again, and a key that has accounts cannot be
  deleted, so that the reason stays visible.
- **Keys from earlier versions** stay as they are: good for one account, without
  other limits.

Orders and expired pre-authorizations are deleted after 90 days, orders not
before their certificate has expired, and expired certificates go to the trash after 30 days. Both can be
changed or switched off for each connector.

A client address can make 600 requests per minute, far more than clients
need (about ten to twenty per certificate). Beyond that they are answered
with `rateLimited` and the time to wait. Behind a proxy that is not in
`general.trusted_proxies` all clients would share one address.

### OpenKCA's own HTTPS certificate

ACME clients refuse a server whose certificate they do not trust, and the
certificate OpenKCA creates for itself names only `localhost`. Give OpenKCA
one for its real host name first ([HTTPS with your own certificate](CONFIGURATION.md#https-with-your-own-certificate)), for
instance issued by your own CA, and let the clients trust that CA. The CA to
trust is the one of OpenKCA's web address, which need not be the one the
connector issues from.

### Behind a proxy

ACME clients sign the address of every request, so OpenKCA must know the
address they use. It takes it from `Host`, which the proxy has to pass on
unchanged ([Behind a TLS proxy](CONFIGURATION.md#behind-a-tls-proxy)). If it cannot, set the
address:

```yaml
acme:
  base_url: https://ca.example.org
```

Then every connector is reached at this address only. A wrong address shows
as `unauthorized` or connection errors right after the client has read the
directory.

## Connectors from earlier versions

An update does not change the keys a connector allows: one made before the
smallest RSA key became 3072 bits still takes 2048, and ML-DSA only if you
ticked it.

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
