# Features

[← Back to README](../README.md)

**Server login**

- Several users with two roles. The **administrator** is made at the first
  start and there is always exactly one: that account cannot be deleted or
  deactivated, and nobody else can get the role. Everyone else is a
  **manager** and can open every database they know a password of, and do
  everything in it. Only the administrator manages users, sees the server
  events, creates and imports databases, and keeps databases open in the
  background.
- The **Users** page (account menu, administrator only) creates managers; the
  menu of a row renames, deactivates and deletes them and resets how they
  sign in. The administrator's own row changes their username. A user's page
  shows the account with its sign-in methods and sessions, removes passkeys
  and security keys and ends sessions. New users, and those who were reset,
  set up their own password, passkey or security key with a one-time link,
  valid for 24 hours; the administrator never knows it.
- The administrator's username is `admin` unless you choose another one.
  Sign in with username and password, with a passkey alone, or with username
  and security key (the last two with `general.webauthn.rp_id` set).
- The **Profile** page (account menu) is everybody's own and laid out like a
  user's page. It lists what they sign in with, handled like the unlock
  methods of a database: a password, passkeys and security keys (up to 32
  together) and a backup code are created, renamed, changed and removed
  there. At least one password, passkey or security key always stays. The
  page also lists and ends sessions. Each change to an account, the user's
  own or another's, is confirmed on its own with the password, a passkey or
  a security key; the dialog says what for. A new password signs the user
  out in all other browsers.
- A lost login is restored with the account's backup code: it asks for a new
  password, passkey or security key, says which others that removes, and then
  shows a new backup code. Databases have backup codes of their own; neither
  restore touches the other. Until an account has a code, the account
  menu shows a notice.
- Passkeys appear in the login field's autofill list next to saved
  passwords, where the browser supports it; the button "Sign in with a
  passkey" keeps working everywhere.
- Right after a login with the password, a password manager that supports
  it (WebAuthn conditional create) adds a passkey for the server login on
  its own, named "Added at sign-in" and the date.
- Removed passkeys disappear from the password manager too (WebAuthn
  Signal API), for the server login and for databases.
- HTTPS with your own certificate from PEM or PKCS#12 files, and a
  post-quantum ML-DSA certificate next to it: each client gets the one it can
  check, with a cross certificate also those that trust only the classic CA.
  Renewed files are used without a restart. The oldest TLS version, the key
  exchanges (also post-quantum ones only) and the cipher suites of TLS 1.2
  [can be set](CONFIGURATION.md#tls-versions-and-cipher-suites).
- New security keys and passkeys may use post-quantum ML-DSA signatures
  where the authenticator offers them.
- One gesture for the server and the databases: a database can let a
  passkey or security key of your account open it (Unlock methods → Server passkey). Signing in with
  that passkey then opens the database too, and goes straight to it when
  it is the only one; the passkey must support the PRF extension.

**Databases**

- Lists every OpenKCA database (`.okca`) and every XCA database waiting to be
  imported (`.xdb`) in the data folder; create new databases and upload
  existing ones (either kind) on the New database screen (the `+` next to
  the database list). An uploaded file is a copy: the original is never
  changed. Several databases can be open at the same time, each
  with its own unlock methods.
- The dashboard counts the databases, those open in this browser and in
  the background, the connectors serving requests from background
  databases and the CRL alerts. It charts the certificates of every
  current OpenKCA database in the data folder by status (valid, expiring
  soon by the database's warning setting, expired, revoked) and by key
  type, read without a password (certificates are not encrypted); XCA
  files and databases still to be upgraded are listed as not counted. The
  charts are computed at start, every 15 minutes and on request.
- Sessions: a warning before the session ends (typing into a page keeps it
  going), signing in again over the page so that a half-filled form is not
  lost and is then sent, *Lock now*, a list of signed-in browsers to end,
  and links that lead to their page after signing in. All tabs of a browser
  follow along. Chrome binds a session to its device, so that stolen
  cookies are of no use elsewhere (Device Bound Session Credentials).
- Unlock methods: a database opens with any of its passwords (up to 5, at
  least 8 characters each), security keys such as a YubiKey, passkeys and
  passkeys of the server login (up to 16 together, through WebAuthn with
  the PRF extension, when `general.webauthn.rp_id` is set) or its one-time
  backup code, and the Background method (a generated secret in the
  configuration file that keeps the database open in the background,
  added and removed in the web UI without a restart). Each
  method wraps the same data key, so methods are added, renamed, changed
  and removed without touching a private key. A login with the backup code
  can only restore access: it asks for a new password, passkey or security
  key, says which other methods that removes, and then shows a new backup
  code. Every change to
  the unlock methods and every export of private keys is confirmed on its
  own with a password, security key or passkey of the database; the dialog
  says what for. Who opened the database with a key or passkey is asked for
  its touch right away. Options can be changed for 2 minutes after a login
  or confirmation. The
  last password, passkey or security key cannot be removed, so a database
  can do without a password; the one the configuration file uses
  cannot be changed or removed while the database is open in the
  background (Stop background takes it out of the file). Until a backup code exists, every database
  page shows a notice. Removing or changing a method deletes the backups,
  which would still open with it. "Replace the data key" makes a new data
  key, re-seals every key and keeps only the password typed with it: the
  way to lock out a lost key or a leaked password for good.
- Shows keys, certificate signing requests, certificates (as a tree under
  their issuers), templates and revocation lists, with search, a column
  chooser and expiry colours, and options per database.
- Lists of more than 500 rows load in parts of 200, the next one when the
  end of the list scrolls near, or with "Show more". Select all selects the
  rows shown. A CA's page lists what it issued the same way.
- The certificate tree begins with the root CAs and has one path of CAs open
  at a time: opening a CA closes the one beside it. Scrolling loads more of
  what the innermost open CA issued; once that is complete, or the CA is
  closed, it goes on with the level above. While the open CA's row is out of
  sight, a bar names it, leads back to it and closes it. The plain view and
  search results are one list without levels.
- An XCA database is imported at its first
  login into a new OpenKCA database of the same name, with a progress page
  while the keys are re-encrypted. Item IDs, names, comments, dates and all
  links carry over; items marked deleted go to the trash. Once the
  new database has been verified (every item and link is there, the
  password opens it, every key opens), the `.xdb` file in the data folder and
  its backups are deleted, so no copy with the old encryption remains there.
- Deleting an item moves it to the trash: it disappears from the lists,
  links to it read as unknown and come back when it is restored. Items are
  deleted for good, private keys included, only from the trash. The lists
  of certificates, keys, requests, templates and connectors have check
  boxes with "select all" in the header and a Delete button that acts on
  the selection after a confirmation (connectors have no trash and are
  deleted for good).
- An audit log ("Events") records every change (keys generated, imported
  and exported, certificates issued, renewed and revoked, CRLs, options,
  unlock method changes, trash) and every successful or failed login, never
  secrets: when, what, on which item, who (the username, with a password or a passkey
  by name, a connector or OpenKCA itself), from which address and with
  which result, plus the details for programs (serial numbers, reasons,
  old and new values). It is shown per database and per item, can be
  filtered by text, category, result and day, and exported as CSV or JSON
  Lines. A change and its entry are stored together or not at all, and a
  private key is exported only once that is recorded. Entries form a chain
  of hashes, sealed with a key only the unlocked database has; "Check
  integrity" tells whether any was changed or removed
  ([details](SECURITY.md#audit-log)).
- The server has a log of its own (account menu → Server events): sign-ins,
  passkeys, server starts, new and uploaded databases. Every event of all
  logs can also go to a syslog server
  ([details](CONFIGURATION.md#audit-log)).
- Private keys are stored with envelope encryption. A random 256-bit data
  key seals every private key with AES-256-GCM, bound to the key's public
  key. Each unlock method wraps that data key with AES-256-GCM under its
  own key: a password's is stretched with Argon2id (256 MiB, 3 passes by
  default, adjustable per database for passwords set later), a security
  key's or passkey's comes from its PRF output and the backup code's from
  its 128 random bits, both through HKDF-SHA256. The wrap is bound to the
  method's ID, type and parameters. Unwrapping the data key is the check:
  no password hash is stored. A key with its own password is sealed with a
  key derived from that password instead.
- The key encryption of an imported database (PBKDF2 with 2048 iterations,
  the legacy 3DES form) and its password hash are left behind: keys under
  the database password during the import, keys with their own password
  the next time that password opens them; the key list points out the keys
  still waiting.

**Keys, requests and certificates**

- "New…" starts from the purpose: root CA, intermediate CA, TLS server,
  TLS client, S/MIME, code signing, SSH key or OpenPGP key. Each purpose
  asks only for what it needs (host names, a name or an e-mail address,
  the issuing CA, the lifetime) and fills in the rest: a key of the
  database's default variant (ECDSA P-384 unless changed in the options;
  RSA for S/MIME, Ed25519 for SSH and OpenPGP),
  key usage and extended key usage, basic constraints. A side panel shows
  the resulting certificate as it is typed, with warnings (a TLS server
  certificate longer than Apple accepts, a certificate that outlives its
  CA). The form can be handed to the full editor with its values; a CA's
  "Issue" and a request's "Sign" lead to the purposes too. The database's
  own templates are offered next to them.
- Simple by default, deep for experts: wherever a new key is created
  (certificate presets, the full editor, keys for certificates, SSH and
  OpenPGP keys) the same picker offers three key families as cards, each
  with a short description, what reads it and the database's default
  variant: ECDSA, RSA and ML-DSA for certificates, EdDSA, ECDSA and RSA
  for SSH, EdDSA, RSA and ECDSA for OpenPGP. With expert fields on
  (the flask in the app bar) every family follows with all its variants:
  EdDSA, RSA-PSS, SLH-DSA, composite and key agreement keys, ML-KEM,
  brainpool and more; the signature hash, issuer alternative names, name
  constraints, OCSP must-staple, further extensions and Netscape
  extensions show too (values they hold are kept and pointed out while
  hidden). Composite ML-KEM keys are marked as drafts.
- The signature hash follows the signing key by default (SHA-256 for
  P-256 and RSA up to 4096 bit, SHA-384 for P-384, SHA-512 for P-521);
  serial numbers are 128 bit random. Imported databases with the
  earlier defaults (SHA-256, 64 bit) switch to these.
- Generate RSA (also as RSA-PSS keys that sign with PSS only), ECDSA
  (P-256/384/521, brainpoolP256r1/384r1/512r1, secp256k1), Ed25519, Ed448,
  X25519 and X448 keys, and the post-quantum ML-DSA (FIPS 204), SLH-DSA
  (FIPS 205, all twelve parameter sets), ML-KEM (FIPS 203), Composite
  ML-DSA (RFC 10073) and Composite ML-KEM keys
  (draft-ietf-lamps-pq-composite-kem); give keys their own password or reset it; check that a private
  key matches its public key. Brainpool and secp256k1 keys are computed
  with Go's generic, not constant-time elliptic curve code.
- Every key that can sign signs certificates, requests and CRLs; RSA keys
  sign with PKCS#1 v1.5 or, with the `-pss` hash choices, with PSS. Keys
  that cannot sign (X25519, X448, ML-KEM, Composite ML-KEM) get their
  certificates from a CA. Certificates, requests and CRLs of all these
  algorithms are read and their signatures verified, also those Go's
  crypto/x509 refuses.
- Create requests and certificates in an editor, which
  starts from a purpose or template, folds key, validity and extensions
  into one-line summaries and lists where the form differs from its
  purpose:
  self-signed or signed by a CA, from a request, with subject, validity
  (in hours, days, months or years, or two dates),
  basic constraints, key identifiers, key usage, extended key usage,
  alternative names (including `DNS:copycn` and `email:copy`), CRL
  distribution points, AIA, name constraints, OCSP must-staple and Netscape
  extensions, with a preview.
- Further extensions in OpenSSL configuration syntax:
  certificate policies with qualifiers, policy constraints and mappings,
  inhibitAnyPolicy, noCheck, dirName and otherName/UPN names, sections and
  any extension as `DER:` or `ASN1:` value.
- Sign requests, create similar certificates and requests, turn a
  certificate into a request, extract public keys, mark requests signed,
  rename, comment and delete items.

**SSH keys**

- Generate SSH keys (Ed25519, ECDSA, RSA) with an SSH comment. Every key
  SSH can use has an SSH page with its `authorized_keys` line, its SSH
  fingerprint and a download of the key pair as a ZIP archive: for
  OpenSSH (private key and `.pub`), for PuTTY (`.ppk` version 3 and the
  RFC 4716 public key) or for older PuTTY versions and WinSCP (`.ppk`
  version 2), optionally protected by a passphrase.
- SSH keys are ordinary keys of the database.

**OpenPGP keys**

- Generate OpenPGP keys (Ed25519 with an X25519 encryption subkey, Ed448
  with X448, ECDSA with ECDH on P-256/384/521 and brainpoolP256r1/384r1/
  512r1, RSA 3072/4096) with any number of user IDs and an expiry, as
  OpenPGP v4 keys for GnuPG and every other program or as v6 keys (RFC
  9580) for Sequoia, OpenPGP.js and gopenpgp. Post-quantum v6 keys (RFC
  9980) are ML-DSA-65+Ed25519 with an ML-KEM-768+X25519 subkey or
  ML-DSA-87+Ed448 with ML-KEM-1024+X448; they are OpenKCA's Composite ML-DSA
  and ML-KEM keys. GnuPG 2.4 knows neither Ed448/X448 as RFC 9580 keys nor
  the post-quantum algorithms.
- Any stored RSA, ECDSA (also on secp256k1), EdDSA or ML-DSA composite
  key, for example an SSH key, can become the primary key of an OpenPGP
  key; further subkeys can be bound to it, such as an SSH key as
  authentication subkey for gpg-agent.
- Every OpenPGP key has a page with its fingerprint, user IDs, subkeys and
  armored public key, and a download of the key pair as a ZIP archive
  (public key, secret key, revocation certificate, as GnuPG keeps them),
  optionally protected by a passphrase.
- Primary keys and subkeys are ordinary keys of the database; the OpenPGP
  certificate (user IDs and signatures) is stored with the primary key.

**Certificate authorities**

- Revoke and unrevoke certificates, manage a CA's revocations (of
  certificates in the database, live or in the trash), set the CRL interval
  and default template, generate CRLs with all options or with one click,
  and renew certificates (new or same serial, optionally revoking or
  deleting the old one).
- Blocked keys: a key whose certificate is revoked as compromised, or that
  you block by hand, gets no more certificates, whichever way they are
  requested; other certificates with the same key can be revoked along
  ([details](CONNECTORS.md#blocked-keys)).
- CRLs and CA certificates are published over plain HTTP and, in
  databases kept open in the background, CRLs are signed automatically
  (see [CRL publishing](CONFIGURATION.md#crl-publishing)). New certificates point to their
  issuer's published CRL and certificate (CDP and AIA) when the user keeps
  the boxes checked.
- OCSP responder (RFC 6960, GET and POST) for all CAs of the databases kept
  open in the background, at one address. A revocation counts within
  moments. Responses are signed by a short-lived responder certificate per
  CA, issued and renewed automatically, so the CA's own key is not used for
  them; post-quantum CAs get a post-quantum responder key. Nonces, several
  certificates per request, and per CA what is said of unknown certificates
  (`unknown`, `revoked` or no answer)
  ([details](CONFIGURATION.md#ocsp)). The OpenSSL index of a CA can still
  be exported; index files are no longer kept on disk.
- Every item has a UUID that never changes. A CA's folder,
  `<data-dir>/ca/<database>/<authority ID>`, is named after its authority
  ID: its certificate's UUID for a new CA, taken over by a renewal with the
  same subject and key, so the folder survives renaming, renewing and a trip
  through the trash. A renewed CA certificate still live gets a new
  authority ID; one in the trash keeps its ID and cannot be restored while
  the renewal holding it is live. The item page shows the UUID and, for a
  CA, its authority ID and folder.

**Connectors**

- EST connectors (RFC 7030) on the Connectors tab issue certificates from
  a CA of the database to devices and services, without anyone logged in:
  `cacerts`, `csrattrs`, `simpleenroll` (HTTP Basic) and `simplereenroll`
  (the current certificate) at `/.well-known/est/<label>/`. Each connector
  sets the key types a request may use (RSA sizes, EC curves, EdDSA,
  ML-DSA, SLH-DSA, composite keys, the weakest request signature hash; from
  the start RSA from 3072 bits, P-256, P-384 and ML-DSA),
  rules for every subject attribute (required, optional, fixed or
  forbidden, with a pattern), the alternative names it takes over (DNS
  patterns, IP ranges, e-mail domains, URI prefixes, a limit, the CN as
  DNS name) and the properties of the certificates, edited as in the
  certificate editor. Requests cannot change key usage, extended key usage,
  basic constraints or validity, which starts an hour before the issuance
  (changeable) for clients whose clocks are behind. Issued certificates are stored
  without a key and linked to their connector; every issue and refusal is
  in the audit log. Connectors work for databases kept open in the
  background ([details](CONNECTORS.md#est)).
- ACME connectors (RFC 8555): each is an ACMEv2 server for one CA, or
  several with profiles that clients choose from by name (CA and lifetime,
  also in hours; draft-ietf-acme-profiles), at
  `/acme/<label>/directory`, for certbot, Caddy, Traefik and other clients.
  Accounts with contact update, key change and deactivation, with RSA,
  ECDSA, Ed25519 or post-quantum ML-DSA keys (RFC 9964); optional
  external account binding (EAB) with keys that can have an end date, a number
  of accounts, allowed names and profiles, and can be revoked with their
  accounts; `http-01`,
  `dns-01`, `tls-alpn-01` and the draft `dns-persist-01`, a DNS record that
  stays and works with any client, with configurable DNS servers and networks,
  repeated until the order expires; host names, wildcards and IP addresses;
  pre-authorization (`newAuthz`); revocation; terms of service, built in at
  `/tos` or your own, which clients must accept unless you make it optional;
  CAA records that say which domains this CA may issue for (optional);
  renewal information (ARI, RFC 9773), which has clients renew early when a
  certificate or its CA is revoked, a profile changes or you ask for it. The rules for keys,
  names, fixed subject attributes and certificate properties are those of
  EST connectors. Accounts can be disabled or deleted, orders accepted,
  rejected or deleted in the web UI, and an order's page shows every
  authorization with its challenges and the log of each check. Old orders
  and expired certificates are cleaned up
  ([guide](ACME.md), [details](CONNECTORS.md#acme)).

**Templates**

- Create, edit and duplicate templates, apply them (all,
  subject only or extensions only), turn certificates and requests into
  templates; a CA's default template applies when issuing with it. XCA's
  template format has no hours: a validity in hours is exported in days,
  rounded up.

**Import and export**

- Export in many formats: certificates as PEM, PEM with key (plain or PKCS#8), DER, PKCS#7, PKCS#12
  (every certificate under its name, using the `pkcs12_enc_algo` option:
  AES-256-CBC by default, PBE-SHA1-3DES and RC2-40 for old Windows and
  Java; AES-256-CBC files use `pkcs12_iterations`, 200 000 by default,
  for the MAC and both encryptions, the most Windows and .NET import
  (OpenSSL writes 2048)), OpenVPN inline tags,
  vCalendar reminders, JSON Web Key and the OpenSSL index; a switch adds
  the certificate chain to PEM, PKCS#7, PKCS#12 and JSON Web Key; keys as PEM
  (public, private, encrypted), DER, PKCS#8, SSH, PVK and JWK; requests,
  CRLs and templates in their formats. Only the formats that can hold a
  key are offered: encrypted traditional PEM takes RSA, EC and DSA keys;
  keys without a traditional form are written as PKCS#8, as OpenSSL 3
  does. PKCS#12 takes every key type; OpenSSL reads the post-quantum ones
  from version 3.5 on, and nothing outside OpenKCA reads composite keys yet.
- Keys also export as OpenSSH private keys with their comment
  (plain or passphrase protected, as ssh-keygen writes them), as PuTTY
  private keys (`.ppk` version 3 or 2, plain or encrypted) and as RFC 4716
  public keys. The first line of a key's comment is its SSH comment.
  OpenPGP keys export as armored or binary public keys, as secret keys
  (plain or passphrase protected: iterated SHA-256 and AES-256 for v4,
  Argon2 and AES-256-OCB for v6) and as revocation certificates. Select
  several items in a list to export them together; every format can
  be shown as Base64 and copied, text formats also as plain text.
- Every row of a table has its actions in a menu behind three dots in the
  last column, which stays in view when the table scrolls sideways: the
  Options of an item or connector without opening its page, also for the
  certificates and CRLs listed on a CA's page, and the actions of trashed
  items, unlock methods, passkeys and revocations. Dialogs open over the
  table, and the action returns to it with the search kept.
- Import PEM (any number of blocks), DER, PKCS#7, PKCS#8 (encrypted with
  PBES2 using PBKDF2 or scrypt, with the PKCS#12 schemes such as
  PBE-SHA1-3DES, old OpenSSL's default, or with PBES1 MD5/SHA-1 and DES or
  RC2; a scheme OpenKCA cannot decrypt, such as Camellia, is reported as
  such, not as a wrong password), PKCS#12 (any
  number of keys and certificates, also certificates or a key alone; a key
  of an unknown type is reported and its certificate still imported), SSH
  keys (`authorized_keys` lines, RFC 4716 public keys, OpenSSH private
  keys in any cipher ssh-keygen offers except 3DES and ChaCha20, PuTTY
  `.ppk` files of version 2 and 3), OpenPGP keys (armored or binary, any
  number of keys, public, secret or secret subkeys only, v4 and v6), PVK,
  CRLs and XCA templates, from files or pasted text. An SSH key's comment
  becomes the item's comment and suggested name, an OpenPGP key's first
  user ID its name; only signatures that verify are kept. Everything
  found is listed for review, with names that can be changed, before
  anything is stored. Existing items are skipped, a private key
  completes a stored public key and an imported CRL adds its revocations to
  the CA. An OpenPGP certificate is stored with its primary key, also when
  the keys are already in the database.
- Download a whole database as a ZIP of PEM files ("Dump database"),
  with the OpenPGP public keys next to their keys and the private keys
  encrypted with a password chosen for the dump.

**Tools**

- Diffie-Hellman parameters (1024 to 4096 bit), generated in the background.
- An OID resolver.
- An inspector that shows files without importing them. It reads every
  format the import reads, plus DH and EC parameters. Each object becomes a
  card. Related objects are stacked: a certificate with its key, request
  and issuer chain, a CRL with its CA, and the contents of one PKCS#12 or
  PKCS#7 file. Each card opens a Details view and an ASN.1 tree, with
  private key values hidden until revealed. Encrypted files are unlocked on
  their card. Opened inside a database, cards can be sent to the import
  review. The board is kept in memory only while you are signed in.
- Opened from inside a database, the tools keep it in the sidebar.

## Database format

| Database                                | OpenKCA                                       |
| --------------------------------------- | --------------------------------------------- |
| OpenKCA `.okca` (schema 12)             | supported                                     |
| older OpenKCA `.okca` schema (1 to 11)  | upgraded in place when opened, after a backup |
| XCA schema 5 to 8 (XCA 2.x and later)   | imported into a new `.okca` on first login    |
| XCA schema below 5, pre-2.0 format      | refused                                       |
| newer XCA or OpenKCA schema             | refused until supported                       |

OpenKCA was called go-ca until version 0.11.0. Its `.gca` files from
those development versions are not supported. From schema 1 on, every
schema change comes with a migration step (`internal/db`, `steps`) that
upgrades older databases when they are opened. Schema 2 added connectors (EST); schema 3 the `server_passkey`
unlock method; schema 4 the `background` unlock method; schema 5 ACME
connectors with their accounts and orders; schema 6 pre-authorizations and
repeated checks of ACME clients; schema 7 the audit log's result, actor,
data and chain of hashes (older entries are taken over); schema 8 the OCSP
responders and each CA's OCSP setting; schema 9 indexes for databases with
many certificates; schema 10 the profiles of ACME connectors; schema 11
when their certificates should be renewed; schema 12 what DNS said about their
orders. An older OpenKCA refuses a database migrated
to a newer schema; the backup taken before the migration still opens with it.

An OpenKCA database is an SQLite file with its own schema (`internal/db`)
and SQLite's application ID `okc1`: every item with a UUID (version 7)
next to its row ID, DER objects as BLOBs with SHA-256
fingerprints, links as foreign keys, templates as JSON, a trash and an
append-only audit table. The `unlock_methods` table holds one wrapped data
key per unlock method (and, for security keys, passkeys and server
passkeys, the WebAuthn credential and PRF salt); the `argon2id` setting is the cost for new
passwords. Private keys and wraps are sealed by `internal/vault`. The
schema was reset to 1 for 0.12.0: databases from earlier development
versions are listed as invalid. Only `internal/xcaimport` reads `.xdb`
files, and it opens them read-only.
