# ACME guide

Certificates for your own network, requested and renewed by the machines
themselves. This guide takes you from an OpenKCA that runs to clients that
look after their own certificates, and then through everything else an ACME
connector can do.

It explains things in the order you need them. Every setting in detail is in
the [connector reference](CONNECTORS.md#acme).

Contents:

1. [How it works](#how-it-works)
2. [Quick start](#quick-start)
3. [Set up your clients](#set-up-your-clients): certbot, Caddy, Traefik, acme.sh, lego, cert-manager
4. [Choose how names are proven](#choose-how-names-are-proven)
5. [Profiles: several CAs at one address](#profiles-several-cas-at-one-address)
6. [Renewal](#renewal)
7. [Control who gets certificates](#control-who-gets-certificates)
8. [Post-quantum certificates](#post-quantum-certificates)
9. [When something does not work](#when-something-does-not-work)
10. [Terms and standards](#terms-and-standards)

## How it works

ACME is the protocol behind Let's Encrypt. A program on your server, the
**client**, asks a CA for a certificate, proves that the name belongs to it
and repeats that before the certificate expires. With an **ACME connector**
OpenKCA is that CA, for names no public CA would certify, such as
`nas.internal`.

```mermaid
sequenceDiagram
    participant C as Client on nas.internal
    participant O as OpenKCA
    C->>O: Register an account (once)
    C->>O: Order a certificate for nas.internal
    O-->>C: Prove it: show this text on port 80
    C->>O: Ready, please check
    O->>C: Fetch the text from nas.internal
    C->>O: Certificate request
    O-->>C: Certificate, valid for 90 days
    Note over C,O: 60 days later: a new order
```

What you get is trusted wherever your own root CA is installed, and nowhere
else.

## Quick start

The example uses `ca.internal` for the machine with OpenKCA and
`nas.internal` for a server that needs a certificate. Put your own names in
their place.

### Before you start

- [ ] OpenKCA runs and has a database with a CA that can sign.
- [ ] Your DNS server (often the router, Pi-hole or AdGuard) knows both
      names.
- [ ] The root CA's certificate is installed on the devices that are to
      trust your certificates.

### 1. Keep the database open

Clients come at any time, also when nobody is logged in. Open your database,
go to **Unlock methods** and choose **Create → Background**. OpenKCA now
opens the database on its own, also after a restart.

### 2. Give OpenKCA a certificate for its own name

ACME works only over HTTPS, and clients refuse a server they do not trust.
The certificate OpenKCA makes for itself is not enough, as it names only
`localhost`.

1. Create a **TLS server** certificate for `ca.internal`, signed by your CA.
2. Export it with its key as PKCS#12 and put the file next to `config.yaml`.
3. Enter it there and restart OpenKCA:

```yaml
general:
  https: true
  tls_cert: ca.p12
  tls_cert_pw: "the password of the file"
```

> [!NOTE]
> This certificate does not renew itself. When you replace the file, OpenKCA
> picks up the new one within a minute, without a restart. If a reverse proxy
> handles HTTPS for OpenKCA, skip this step and see
> [Behind a TLS proxy](CONFIGURATION.md#behind-a-tls-proxy).

### 3. Create the connector

On the **Connectors** tab choose **Create → New ACME connector**.

| Field | Enter | Why |
| --- | --- | --- |
| Name | `Home` | shown in lists only |
| Label | `home` | becomes part of the address |
| Issuing CA | your CA | signs the certificates |
| DNS patterns | `*.internal, *.local` are there; add others, such as `*.home.arpa` | a name that fits none is refused |

Leave the rest as it is and save. The connector's page shows the address your
clients need, the **directory**:

```
https://ca.internal:9080/acme/home/directory
```

### 4. Check it

From the server that needs the certificate:

```sh
curl --cacert my-root-ca.pem https://ca.internal:9080/acme/home/directory
```

A short JSON text means that the name, the certificate and the connector are
right. An error here is about the connection, not about ACME: see
[When something does not work](#when-something-does-not-work).

### 5. Get the first certificate

With certbot, on `nas.internal`, while nothing else uses port 80:

```sh
export REQUESTS_CA_BUNDLE=/etc/ssl/my-root-ca.pem
certbot certonly --standalone --agree-tos -d nas.internal \
  --server https://ca.internal:9080/acme/home/directory
```

That is all. The certificate appears in OpenKCA under **Certificates**, and
the connector's page leads to the account and the order.

## Set up your clients

Use the directory of your connector as the server. Parts marked *binding key*
are only for connectors that [ask for one](#only-clients-you-invited).

| Client | Good for | Renews early when OpenKCA asks |
| --- | --- | --- |
| [certbot](#certbot) | single servers, nginx, Apache | yes |
| [Caddy](#caddy) | web server and proxy with automatic HTTPS | yes |
| [Traefik](#traefik) | containers | no, by its own schedule |
| [acme.sh](#acmesh) | NAS, router, small systems | yes |
| [lego](#lego) | scripts, post-quantum keys | yes |
| [cert-manager](#cert-manager) | Kubernetes | only with the feature gate `ACMEUseARI` |

This is as of certbot 5.12, Caddy 2.11, Traefik 3.8, acme.sh 3.1, lego 5.10
and cert-manager 1.22.

### certbot

```sh
export REQUESTS_CA_BUNDLE=/etc/ssl/my-root-ca.pem
certbot certonly --standalone --agree-tos -d nas.internal \
  --server https://ca.internal:9080/acme/home/directory \
  --eab-kid <key ID> --eab-hmac-key <key>      # binding key
```

> [!IMPORTANT]
> certbot does not remember `REQUESTS_CA_BUNDLE`. Set it for the automatic
> renewal too, for instance as `Environment=REQUESTS_CA_BUNDLE=…` with
> `systemctl edit certbot.service`. You can leave it out if certbot uses the
> system's list of CAs and your root CA is in it. A certbot installed with
> pip has a list of its own.

### Caddy

```
(openkca) {
	tls {
		issuer acme {
			dir https://ca.internal:9080/acme/home/directory
			trusted_roots /etc/ssl/my-root-ca.pem
			eab <key ID> <key>      # binding key
		}
	}
}

nas.internal {
	import openkca
	reverse_proxy 127.0.0.1:8080
}
```

> [!WARNING]
> The global option `acme_ca` alone is not enough for home networks. For
> names under `.internal`, `.local`, `.localhost` and `.home.arpa`, and for
> private IP addresses, Caddy then uses a CA of its own without telling you.
> Import the block above in every such site. If a browser shows "Caddy Local
> Authority" as the issuer, this is why.

### Traefik

```yaml
entryPoints:
  web:
    address: ":80"
  websecure:
    address: ":443"

certificatesResolvers:
  openkca:
    acme:
      caServer: https://ca.internal:9080/acme/home/directory
      caCertificates:
        - /etc/ssl/my-root-ca.pem
      storage: /data/acme.json
      certificatesDuration: 2160      # your profile's lifetime in hours
      httpChallenge:
        entryPoint: web
      eab:                            # binding key
        kid: <key ID>
        hmacEncoded: <key>
```

Then set `certResolver: openkca` in the `tls` section of your routers.

Traefik decides by `certificatesDuration` when to renew: 30 days before the
end for 90 days, 10 days before it for 30 days. Keep it in step with the
lifetime in OpenKCA.

### acme.sh

```sh
acme.sh --register-account \
  --server https://ca.internal:9080/acme/home/directory \
  --ca-bundle /etc/ssl/my-root-ca.pem \
  --eab-kid <key ID> --eab-hmac-key <key>      # binding key

acme.sh --issue -d nas.internal -w /var/www/html \
  --server https://ca.internal:9080/acme/home/directory \
  --ca-bundle /etc/ssl/my-root-ca.pem
```

`-w` is the folder your web server serves on port 80.

### lego

```sh
export LEGO_CA_CERTIFICATES=/etc/ssl/my-root-ca.pem
lego run --server https://ca.internal:9080/acme/home/directory \
  --accept-tos --email me@home.internal --http -d nas.internal \
  --eab --eab.kid <key ID> --eab.hmac <key>      # binding key
```

Run the same command every day: lego 5 renews when it is time and does
nothing otherwise.

### cert-manager

```yaml
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: openkca
spec:
  acme:
    server: https://ca.internal:9080/acme/home/directory
    caBundle: <base64 of my-root-ca.pem>
    privateKeySecretRef:
      name: openkca-account
    externalAccountBinding:           # binding key
      keyID: <key ID>
      keySecretRef:
        name: openkca-eab
        key: secret
    solvers:
      - http01:
          ingress:
            ingressClassName: nginx
```

OpenKCA and the cluster both have to reach the names: with `http01`, the
name must lead to the ingress from OpenKCA's side too.

### Clients with RSA keys

New connectors accept RSA keys from 3072 bits. Most clients use ECDSA unless
you ask for RSA. These two then make 2048 bits, which is refused:

| Client | What to set |
| --- | --- |
| certbot with `--key-type rsa` | add `--rsa-key-size 3072` |
| cert-manager, which uses RSA unless told otherwise | `privateKey: {algorithm: ECDSA, size: 384}` in the Certificate, or `size: 3072` for RSA |

If a device can only do 2048 bits, lower the limit under **Key requirements**
of the connector.

## Choose how names are proven

A proof is called a **challenge**. The client picks one that the connector
allows. If you are not sure, this is the way to choose:

```mermaid
flowchart TD
    A{Do you need a wildcard<br/>such as *.lab.internal?} -- Yes --> B
    A -- No --> C{Can OpenKCA reach<br/>the machine?}
    C -- "Yes, on port 80" --> H[http-01]
    C -- "Only on port 443" --> T[tls-alpn-01]
    C -- No --> B{Can the client<br/>change your DNS?}
    B -- Yes --> D[dns-01]
    B -- No --> P[dns-persist-01]
```

| Challenge | What the client or you must do | Wildcards | IP addresses |
| --- | --- | :---: | :---: |
| `http-01` | the client shows a text on port 80 | – | ✓ |
| `tls-alpn-01` | the client shows a special certificate on port 443 | – | ✓ |
| `dns-01` | the client sets a new DNS record every time | ✓ | – |
| `dns-persist-01` *(draft)* | you set one DNS record, once | ✓ | ✓ |

The first three are allowed from the start.

> [!TIP]
> OpenKCA asks the DNS server of its own machine first, then `8.8.8.8`,
> `9.9.9.9` and `1.1.1.1`. Internal names that your server does not know are
> then sent to these public servers. Empty the list **DNS servers** in the
> connector if you do not want that.

### One DNS record instead of a proof every time

`dns-persist-01` suits machines that OpenKCA cannot reach and that should not
get access to your DNS. You create one record by hand; from then on every
order for the name is accepted at once. The client needs no special support:
OpenKCA looks for the record by itself.

1. In the connector, enter a name for your CA under **Names of this CA in
   DNS**, such as `ca.internal`, and tick **dns-persist-01 (draft)**.
2. Start your client once. The attempt fails, but the client now has an
   account.
3. Open that account from the connector's page, enter the host name and
   choose **Make record**.
4. Copy the record into your DNS. It looks like this:

   ```
   _validation-persist.nas.internal. IN TXT "ca.internal; accountdigest=sha-256/…"
   ```

5. Start the client again, with the same command as before.

Good to know:

- **Whoever has the account's key** gets certificates for the name, as long
  as the record is there. Protect the key, and delete the record when the
  machine is gone.
- **Tick *Also for wildcards*** for `*.nas.internal`. **An end date** lets
  the record expire by itself.
- **The record breaks** when the client gets a new account key or reaches
  OpenKCA under another name. Make a new one then.
- **The standard is not finished** (this is draft 04). Options of clients for
  older drafts, such as `--dns-persist` of lego 5.10, do not work with it.
  Leave them out; the record works without them.

## Profiles: several CAs at one address

A profile is a CA with a lifetime. A connector starts with one, `default`.
Add more with **+** in the section **Issuing CA**, and clients can choose by
name. For example:

| Profile | CA | Lifetime | For |
| --- | --- | --- | --- |
| `default` *(default)* | Home CA | 90 days | everything that names no profile |
| `short` | Home CA | 7 days | machines that renew reliably |
| `pq` | Home PQ CA (ML-DSA) | 30 days | post-quantum tests |

| Client | How it asks for the profile `short` |
| --- | --- |
| certbot | `--preferred-profile short`, or `--required-profile short` to accept no other |
| Caddy | `profile short` in the `issuer acme` block |
| Traefik | `profile: short` in the resolver |
| acme.sh | `--cert-profile short` |
| lego | `--profile short` |
| cert-manager | `profile: short` in the issuer |

With a single profile clients see none, and its name does not matter.

## Renewal

Newer clients ask OpenKCA when to renew (*ACME renewal information*, ARI).
That has two advantages: you set the time in one place, and you can have
certificates replaced before their time.

| When | Clients are asked to renew |
| --- | --- |
| Normally | after two thirds of the lifetime, so after 60 of 90 days; after half of it below 10 days |
| You set **Clients renew after** in the profile | after that share, from 10 to 90 % |
| The profile gets another CA or a shorter lifetime, is renamed or removed | within a day |
| The CA is revoked | within a day, as soon as the profile has another CA |
| You choose **Renew early** in the Options menu of a connector or an order | within a day |
| The certificate is revoked | at once |

Clients ask about every 6 hours, so allow for that. The ones that do not ask
renew by their own schedule; the [table of clients](#set-up-your-clients)
says which.

**To move to a new CA**, for instance, choose it in the profile and save.
Clients that ask have certificates from the new CA within about a day.
Install the new root CA on your devices first.

## Control who gets certificates

From the start, everyone who reaches OpenKCA can register, but gets
certificates only for names that fit the patterns and that they prove. For
many home networks that is enough. You can go further:

### Only clients you invited

Switch on **Accounts need a binding key (EAB)** in the connector. Then create
a key for each client under **Binding keys** on the connector's page. It
consists of a key ID and a key. Copy the key at once: it is not shown again.

Each key can have limits. All are optional, and you can change them later:

| Field | What it does | Left empty |
| --- | --- | --- |
| **Accounts** | how many accounts the key can register; the form starts with 1 | any number |
| **Expires** | the last day on which it registers accounts (UTC); accounts it has registered go on | never |
| **Allowed names** | the names its accounts can get, such as `*.lab.internal`, `nas.internal` or `10.0.0.0/8` | all the connector allows |
| **Allowed profiles** | the profiles its accounts can use; with a single one, clients need not ask for it | all |

`*.lab.internal` stands for every name below `lab.internal`, but not for
`lab.internal` itself. Limits only narrow what the connector allows, and a
change counts from the client's next order.

> [!TIP]
> **One key for many machines?** Clear **Accounts**, limit the names and set a
> last day. If one key per machine is practical, take that: you can then lock
> out a single one.

**To lock a client out for good**, open its binding key and choose **Revoke
key**. The key and all accounts registered with it are blocked and their open
orders end. Tick the box to revoke their certificates as well. This cannot be
undone; to lock out one client for a while, disable its account instead.

Clients that registered before you switched binding keys on are refused until
they register again with a key.

### Only domains that allow this CA

A domain can list in DNS who may issue certificates for it, in a **CAA
record**:

```
home.example.org. IN CAA 0 issue "ca.internal"
```

Enter the name under **Names of this CA in DNS** and switch on **Check CAA
records before issuing**. OpenKCA then refuses names whose domain has such
records but does not name your CA. Domains without them are not affected. The
connector's page shows the record to copy.

> [!CAUTION]
> Many public domains already have a record for Let's Encrypt or another CA.
> Before you switch the check on, add one for your CA next to it.

### Watch and step in

The connector's page leads to all **Accounts** and **Orders**.

- **Disable an account**, and its client gets nothing more until you enable
  it again.
- **Accept an order** to issue without a proof, or **reject** it. Accepting
  is written to the audit log.
- **Revoke a certificate**, and the client is asked to replace it at once. To
  stop it, disable its account first.
- **Block a key** that may have been stolen. See below.

### When a certificate's key was stolen

Revoke the certificate with the reason **Key compromise**. OpenKCA then also
**blocks its key**: no certificate is issued for it any more. If other valid
certificates have the same key, the dialog lists them and can revoke them, too.

The same happens when a client reports it, for instance:

```sh
certbot revoke --cert-path /etc/letsencrypt/live/nas.internal/cert.pem \
  --reason keycompromise --server https://ca.internal:9080/acme/home/directory
```

Most clients make a new key for each certificate and need nothing else. One
that keeps its key is refused until it makes a new one:

| Client | What to do |
| --- | --- |
| certbot | `certbot renew --cert-name nas.internal --force-renewal --new-key` |
| acme.sh | `acme.sh --renew -d nas.internal --force --always-force-new-domain-key` |
| cert-manager | `rotationPolicy: Always` under `privateKey`, the default since 1.18 |

All blocked keys are listed under **Blocked keys** on the Keys page. There you
can unblock one that was blocked by mistake. More about it:
[Blocked keys](CONNECTORS.md#blocked-keys).

## Post-quantum certificates

Large quantum computers could one day forge the signatures in use today. OpenKCA
supports ML-DSA, a signature made to withstand them, in three places. Each
works without the others:

| Where | What to do |
| --- | --- |
| **Certificates for clients** | create a CA with an ML-DSA key and add a [profile](#profiles-several-cas-at-one-address) for it |
| **Keys of clients** | nothing for new connectors; in older ones tick ML-DSA under **Key requirements** |
| **OpenKCA's own HTTPS** | add a second certificate with `tls_pqc_cert` ([how to](CONFIGURATION.md#post-quantum-certificate)) |

Accounts with ML-DSA keys are accepted without any setting. To require
post-quantum encryption for every connection, see
[TLS versions and cipher suites](CONFIGURATION.md#tls-versions-and-cipher-suites).

With lego, for instance, a certificate with an ML-DSA key from an ML-DSA CA:

```sh
lego run --server https://ca.internal:9080/acme/home/directory \
  --accept-tos --email me@home.internal --http -d pq.internal \
  --profile pq --key-type MLDSA65
```

> [!NOTE]
> Keep a classic CA as the default. Programs that do not know ML-DSA cannot
> use these certificates; OpenSSL, for one, needs version 3.5.

## When something does not work

**Start with the order's page** (connector → Orders). It lists every check
with its time, the DNS servers asked and the addresses tried, in plain words.
If there is no order, the client did not get that far: look at its own
messages.

| What you see | What it means | What to do |
| --- | --- | --- |
| A certificate error before anything else | the client does not trust OpenKCA's HTTPS certificate, or it has another name | [Step 2](#2-give-openkca-a-certificate-for-its-own-name), and give the client your root CA |
| The directory is not found or not available | the connector is not active | its page says why, for instance *Inactive: the database is not open in the background* |
| `unauthorized`, or connection errors right after the directory | a proxy changes the host name | pass on `Host`, or set [`acme.base_url`](CONNECTORS.md#behind-a-proxy) |
| `"…" is not an allowed DNS name` | the name fits no pattern | add it to **DNS patterns** |
| `the RSA key has 2048 bits, at least 3072 are required` | the client makes too small a key | [set a larger one](#clients-with-rsa-keys) |
| `externalAccountRequired`, or a message about *external account binding* | the connector wants a binding key | [create one](#only-clients-you-invited) |
| `the external account binding is not valid`, or its key *was revoked* or *has expired* | the binding key was mistyped or registers no more accounts | check the key, or create another |
| `the binding key of the account was revoked` | the account is blocked for good | register a new account with another key, if the client may come back |
| `the binding key of the account does not allow …` | the name or profile is not among the key's limits | change them on the binding key's page |
| `this key is blocked as it may be compromised` | the certificate's or account's key is [blocked](#when-a-certificates-key-was-stolen) | have the client make a new key |
| `this server does not offer the profile` | wrong name, or its CA cannot issue | compare it with the connector's page |
| The client waits, then gives up | OpenKCA cannot check the name | the order's page: is the name in DNS, is the port open, does a firewall block OpenKCA? |
| `the CAA records of … do not allow this certificate` | the domain names other CAs only | [add a record](#only-domains-that-allow-this-ca) for your CA |
| `rateLimited` | more than 600 requests a minute from one address | behind a proxy, set [`trusted_proxies`](CONFIGURATION.md#behind-a-tls-proxy) |
| The browser does not trust the finished certificate | your root CA is missing on that device | install it; Firefox may need it in its own settings |

OpenKCA in a container checks names from inside that container. Its DNS
server and its way to your network may differ from those of the host.

## Terms and standards

| Term | Meaning |
| --- | --- |
| Account | a client's registration; its key signs every request |
| Authorization | the state of the proof for one name in an order |
| Binding key (EAB) | an invitation that lets one client register |
| CAA record | a DNS entry that says which CAs may issue for a domain |
| Challenge | a way to prove a name |
| Directory | the address of an ACME server, all a client needs to know |
| ML-DSA | a signature that is to withstand quantum computers |
| Order | a request for one certificate, with one or more names |
| Profile | a CA and a lifetime that a client can choose |

| Standard | What it covers |
| --- | --- |
| [RFC 8555](https://www.rfc-editor.org/rfc/rfc8555) | ACME, with `http-01`, `dns-01`, accounts and binding keys |
| [RFC 8737](https://www.rfc-editor.org/rfc/rfc8737) | `tls-alpn-01` |
| [RFC 8738](https://www.rfc-editor.org/rfc/rfc8738) | certificates for IP addresses |
| [RFC 8659](https://www.rfc-editor.org/rfc/rfc8659), [RFC 8657](https://www.rfc-editor.org/rfc/rfc8657) | CAA records and their ACME options |
| [RFC 9773](https://www.rfc-editor.org/rfc/rfc9773) | renewal information (ARI) |
| [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964) | ML-DSA keys for accounts |
| [Profiles, draft 03](https://datatracker.ietf.org/doc/draft-ietf-acme-profiles/) | choosing a profile |
| [dns-persist-01, draft 04](https://datatracker.ietf.org/doc/draft-ietf-acme-dns-persist/) | the DNS record that stays |
