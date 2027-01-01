# Security

[← Back to README](../README.md)

- Everybody signs in with a username and an Argon2id-hashed password, a
  passkey, or a username and a security key. All of it is in
  `data/.openkca/server-users.json` (readable by the owner only). A user
  always has at least one of these; a password is not required. A wrong username and a wrong password get the same answer after
  the same work; only the server log and the audit log say which it was,
  without a name that does not exist. A database's unlock methods still
  apply after it. Both logins are rate limited: 5 failures a minute, for the server
  per client address (per /64 network with IPv6), for a database per
  database. Every attempt counts before it is checked, so parallel ones do not get
  around it. After 30 failed logins a minute from any addresses,
  each check takes a second longer. The server login, the databases and the EST
  connectors each run at most two Argon2id computations at a time, so parallel attempts cannot exhaust memory.
- A successful login takes back only its own attempt, not the failed ones of
  the same address: with an account of their own, nobody gets more guesses
  at somebody else's password.
- There is exactly one administrator, whose account can be neither deleted,
  deactivated nor managed by anyone else, and whose role cannot be given
  away; a users file that says otherwise stops the server from starting.
  Everyone else is a manager. The server checks the role on every request
  for user management, the server events, creating or importing databases and
  keeping them open in the background.
- Roles do not open databases, the administrator's neither: that takes one
  of the database's unlock methods. Inside an open database there are no
  roles: whoever knows a password of it can do everything in it, also change
  its unlock methods or replace its data key, which locks others out. Give
  each manager an unlock method of their own rather than sharing a password;
  removing it takes the access back.
- A database is open for the login that opened it. A server passkey opens a
  database only for the user it belongs to. Managers see the names of all
  databases, but certificate statistics, CRL warnings and background errors
  only of those they have open.
- Asking for a security key by username tells nothing about users: for a name
  that does not exist or has no security key, the browser is asked for
  made-up keys, always the same for that name, which look like real ones
  (derived with a secret key in `server-users.json`). A user with three or
  more security keys can be told apart by their number.
- An account can have a backup code: 128 random bits, shown once and stored
  as a hash. A login with the username and the code is for getting back in
  and for nothing else, as with a database's (below): the server refuses that
  session everything, all databases included, but the page that sets up a new
  password, passkey or security key. This removes every other one and the used
  code and makes a new code, in one step (one file, replaced at once), and
  signs the user out in every browser. Until then nothing changes and the
  code stays valid. Wrong codes count toward the login rate limit.
- Accounts and databases are restored apart. An account's backup code opens
  no database, and a database's changes no account. A passkey or security key
  removed from an account no longer opens the databases it was added to;
  nobody is locked out by that, since these do not count as one of the
  methods a database must keep.
- A new user, or one who was reset, sets up how they sign in with a one-time link:
  a random 256-bit token, of which the server keeps only a hash, valid once
  and for 24 hours. It is in the address's fragment, which browsers do not
  send, so it is in no proxy's log. Whoever has the link can use it: send it
  over a channel you trust. It leads to a session that reaches only the page
  for that, and is used up once that is done. The administrator does not
  learn the password. A reset removes the password, all passkeys and security
  keys and the backup code at once.
- Resetting a user, deactivating and deleting a user end all their
  sessions at once, which closes their databases. A deleted user may still
  know passwords of databases: change those.
- When somebody else signs in over a page that was locked or whose session
  ended, the page is left at once.
- Forms sent by another website are refused (`Sec-Fetch-Site`, or `Origin`
  compared with `Host`), the login included.
- A login ends after 30 minutes without use and after 12 hours in any case
  (`general.idle_timeout`, `general.max_session`), and closes the databases it opened.
- The browser has one session cookie, a random 256-bit token. Over TLS it is
  named `__Host-okca`: browsers take such a cookie only from this very host over
  TLS, so a subdomain cannot plant one. The server keeps only the token's
  SHA-256 hash, in memory, and gives out a new token at every login. The open
  databases belong to that session and have no cookie of their own.
- A session is bound to its device where the browser can (Device Bound
  Session Credentials: Chrome, rolled out since version 145 on Windows and
  147 on macOS). After the login the browser makes a key in the TPM or
  Secure Enclave. From then on every request also needs a second cookie,
  `__Host-okca-device`, which lasts 10 minutes and is renewed only for a
  challenge signed with that key. Copied cookies are thus of no use on
  another device after at most 10½ minutes. A bound session never falls back:
  without the second cookie the user signs in again, and the attempt is
  recorded in the server's audit log, once per address. Limits: malware that runs on the device
  itself can still use the session there, and could interfere while the key
  is made. Until the browser first sends the second cookie, at most 15
  seconds, requests without it are taken, as they may have been on their
  way.
  It needs HTTPS with a certificate the browser trusts: Chrome does not bind
  after a certificate warning was clicked away. Other browsers go on
  with the session cookie alone; the *Profile* page shows which are bound.
  `general.device_bound_sessions: false` turns it off.
- A page asks how long its session lasts without making it last longer. When
  it ended, or with *Lock now*, the databases are closed, their keys wiped and
  the page is covered until the user signed in again. What was typed stays
  in the page meanwhile, in the browser's memory only.
- The page to return to after a login must be a path on this server.
- The *Profile* page lists every browser the user is signed in with and ends
  single ones or all others; the administrator does so for everybody on the
  *Users* page. A new password ends all others by itself.
- A signed-in browser alone changes nothing about the account: a new
  username, password or backup code and adding, renaming or removing a passkey
  or security key each need the current password, or a registered passkey or
  security key with user verification. The same goes for managing users. The
  dialog names the change; the approval allows just that one, once, within 2
  minutes, and only for who asked. So any registered passkey can also set a
  new password: remove the passkey of a lost device. Failed confirmations count toward
  the login rate limit, and all are in the server's audit log.
- Without a backup code, a manager who cannot sign in is reset by the
  administrator, and the administrator gets a new password on the server with `openkca set-password` or `openkca
  setup`: whoever can write the data
  folder controls the accounts.
- Before anyone is signed in, the login reads at most 64 KiB of a request,
  and nothing from an address that is rate limited.
- With `general.webauthn.rp_id` set, passkeys can replace username
  and password at the login (any number of devices, up to 32). They prove who
  signs in (discoverable WebAuthn assertion with user verification), and
  open only the databases that let them (below).
  `server-users.json` holds only their public keys and the
  salt the logins evaluate the passkeys' PRF over. Adding one needs a confirmation (above), or the
  password typed at the login of this session less than 2 minutes before, when
  the browser's password manager adds a passkey on its own (an automatic
  upgrade, once per login). A stolen session thus cannot add a passkey of
  its own. Signing in with a passkey always needs user verification. Failed
  passkey logins count toward the same rate limit as the password. A synced passkey makes the account it
  syncs with a way into the server login. Removing one needs a
  confirmation too and signs out the other browsers that signed in with it.
- The browser is told through the WebAuthn Signal API which passkeys are
  still registered: the Profile page and every passkey login list the
  user's server passkeys, each database's Methods page lists its security
  keys and passkeys, and the password manager deletes the others. A passkey
  the server login does not know is reported as unknown only if it was made
  for the server login (its user handle), never one of a database. Removing
  a passkey from a database therefore also removes it from the password
  manager, and a copy of the file made before can no longer be opened with
  it.
- A database may let a server passkey open it (unlock method type
  `server_passkey`): every server passkey login asks for the passkey's PRF
  output for one fixed salt (a discoverable login cannot ask per passkey),
  and that output wraps the database's data key as for a database passkey.
  The method is added like any other: after a confirmation, with a touch
  of that passkey. It is bound to that one passkey's PRF
  secret, so neither the administrator's password nor another passkey opens the
  database, and adding a server passkey gives no access to databases. At
  the login the output opens each such database and is cleared; it is not
  kept in the session. A login without a PRF output (a security key in
  Safari) signs in and leaves the databases locked. The salt is not secret
  and never changes. Removing the passkey from the server login stops it
  opening the databases (their method is marked and can be removed); the
  other unlock methods keep working. With `general.webauthn.open_databases:
  false` the login opens no database, and a server passkey opens one only in
  that database's own login: fewer data keys are in memory. A synced server passkey makes the
  account it syncs with a way into the server and those databases.
- New security keys and passkeys may use ML-DSA (FIPS 204, post-quantum)
  signatures; the browser chooses from ML-DSA-44/65/87, EdDSA, ES256 and
  RS256, in that order.
- Database passwords need at least 8 characters. A database is only as
  strong as its weakest unlock method.
- Taking out private keys (export, dump, SSH and OpenPGP downloads) and
  every change to the unlock methods are confirmed one by one, with a
  password, security key or passkey of the database: a login does not
  count, however recent. The dialog names the action. Its confirmation
  allows just that action on those items, once, within 2 minutes, and only
  in the page that asked: another browser with a copy of the session cookie
  cannot use it. It is recorded in the audit log, with the method used.
  Replacing the data key asks for the password that stays, which confirms it.
- Changing options and a new connector password need a login or a
  confirmation in the last 2 minutes.
- Removing or changing a method closes the database in other browsers that
  opened it with that method. It does not revoke it in copies of the file
  made before (OpenKCA deletes its own backups). To lock out a lost key or
  a leaked password, replace the data key.
- Security keys and passkeys unlock through WebAuthn's PRF extension: the
  authenticator computes an HMAC over a salt OpenKCA stores, and HKDF turns
  that output into the key that wraps the data key. The output travels to
  the server inside TLS and is cleared right after use. The assertion is
  verified too (challenge, origin, signature, user verification) with
  `github.com/go-webauthn/webauthn`. A synced passkey makes the account it
  syncs with a way into the database.
- The backup code is 128 random bits and shown once. A login with it is
  for getting back in and for nothing else: the server refuses that session
  everything in the database but the page that sets up a new password,
  passkey or security key. This removes every other unlock method and the
  used code and makes a new code, all in one transaction, closes the
  database in every other browser and deletes OpenKCA's older backups.
  Until then nothing changes and the code stays valid, so that a closed
  browser or a restart does not lock its owner out for good. The one method
  that stays is the one of a database kept open in the background, so that
  its connectors and CRLs go on; the page says so. A Background secret logs
  nobody in, but a `password` set by hand in the configuration still opens
  the database. The data key stays the same: after a theft, replace it.
- A database keeps at least one password, passkey or security key. Server
  passkeys do not count, since the server login can drop them. One without
  any password depends on `general.webauthn.rp_id`: when that changes or is
  removed, only the backup code opens it, to set a new password. The last
  password cannot be removed while WebAuthn is off.
- A database configured with a `password` has its data key in memory for
  as long as OpenKCA runs, and the password is stored in plain text in the
  configuration file: anyone who can read that file or the process memory
  can sign with its CA keys. Keep databases open in the background only
  when they need unattended CA work. Keys with their own password stay
  locked. The Background unlock method stores a generated 256-bit secret
  there instead of a password (HKDF, like the backup code): nobody chooses
  or reuses it, and it opens only its own method, so it cannot be used to
  log in through the web UI. OpenKCA writes it with mode 0600. Removing the
  method in the web UI deletes it from the database and the file.
  `password_file` keeps the password out of the configuration.
- EST connectors sign with the keyring of a database kept open in the
  background, so they inherit its risk: anyone who passes a connector's
  checks gets a certificate from its CA. They answer only over TLS (or from
  a trusted proxy with `X-Forwarded-Proto: https`), take nothing from a
  request but the public key, the subject and the alternative names its
  rules allow, and refuse a profile with `CA:TRUE`. A connector password is
  generated with 144 random bits (or set to at least 12 characters), stored
  as an Argon2id hash and shown once; failed attempts count per client
  address before the password is checked (5 per minute), and at most two
  checks run at a time. Re-enrollment accepts only a certificate the same
  connector issued, still valid and not revoked; a client certificate
  passed in a header is believed only from `trusted_proxies`.
- ACME connectors carry the same risk and answer only over TLS too. Every
  request is signed by the account's key and bound to its address and a
  one-time nonce. A certificate needs a proof for each name, unless an
  administrator accepts the order by hand, which the audit log records. The
  names in the request must be exactly those of the order, and an order
  yields one certificate at most.
  - Accounts with ML-DSA keys sign their requests in a way that withstands
    quantum computers; external account bindings (HMAC-SHA-256 with 256-bit
    keys) do in any case. OpenKCA does not require ML-DSA of clients.
  - Every account can use every profile, unless its binding key limits them.
    The descriptions in the directory
    show the names of the CAs and the lifetimes to anyone who can reach it.
  - A `dns-persist-01` record is as good as a proof for as long as it is in
    DNS: whoever has the account's key gets certificates for the name. It
    is bound to that key and account, so nobody else can use it, and a
    disabled account cannot either. Give it an end date, or delete it when
    the client is gone.
  - CAA records are an extra limit for what OpenKCA issues, not for others
    that have a CA's key. OpenKCA believes the DNS servers of the connector
    and does not check DNSSEC: whoever controls the way to them can make
    records disappear, as they can make those of the challenges appear.
  - Renewal information needs no signature, as RFC 9773 has it: whoever has
    a certificate, or its key identifier and serial number, can see when it
    should be renewed, and so guess that it was revoked. It is a request to
    the client only; a certificate that must not be used has to be revoked.
  - Nonces are valid for an hour. Each carries a MAC made with a key that
    exists only while OpenKCA runs, so handing them out takes no memory and
    a flood of requests for them does not void those of others. Only used
    ones are kept, up to 200 000; beyond that the oldest are refused
    unseen, never accepted twice.
  - The checks make OpenKCA connect to hosts that clients name. Loopback,
    link-local and multicast addresses are refused unless a connector lists
    them; the address that was checked is the one connected to, redirects
    are checked again and lead to ports 80 and 443 only, and what a host
    answers is never shown to the client. Everything else OpenKCA's machine
    can reach can be probed for an open port 80 or 443: restrict
    *Networks the checks may reach*, or require binding keys, where that
    matters.
  - A failing check is repeated in short rounds until the order expires, so
    a client can have OpenKCA connect to a host it names for up to a day. At
    most 8 checks run at a time, 4 of them for one account.
  - A name proven in advance (`newAuthz`) counts for the account's orders
    for 24 hours without another check, also if the name has changed hands
    since. Shorten that time where names move, or deactivate the
    pre-authorization on the account's page.
  - Whoever controls the DNS answers or the network path between OpenKCA and
    a host can prove its names. Use DNS servers you trust. The preset
    asks public servers for names the system's DNS server does not know.
  - Without binding keys, anyone who reaches OpenKCA can register an
    account. All ACME requests (600 per minute), new accounts (30 per hour)
    and refused signatures (20 per minute) are limited per client address
    (per /64 with IPv6), and open orders per account, pending
    pre-authorizations included.
    Failures of unknown clients go to the server log, not to the audit log.
  - Binding keys are sealed with the database's data key, shown once and
    erased when they have registered their last account or are revoked. One that
    can register several accounts stays in the database until then, and whoever
    gets hold of it can register: give it a last day and limit its names.
  - Revoking a binding key locks out all its accounts, but the certificates they
    have stay valid unless you revoke them, too.
- A key that may be compromised is blocked: no connector and nobody in the
  web UI gets another certificate for it ([Blocked
  keys](CONNECTORS.md#blocked-keys)). The key is compared, not the certificate
  or the file it came in. The list is per database: block a key in each that
  uses it. It says nothing about keys nobody has reported, and OpenKCA does not
  check keys against public lists of compromised ones.
- HTTPS (`https: true`, off by default for a TLS proxy in front), HSTS, strict Content Security Policy without inline
  scripts, `SameSite=Strict` cookies plus CSRF tokens.
- An ML-DSA certificate can stand next to the classic one
  ([Post-quantum certificate](CONFIGURATION.md#post-quantum-certificate)).
  A client that accepts both kinds is as safe as the weaker one: an attacker
  who can forge classic signatures can still show it a classic certificate.
  Only clients that trust the ML-DSA CA alone are out of their reach.
- Connections use TLS 1.2 or 1.3 with Go's safe cipher suites, and
  post-quantum key exchange with clients that have it. `config.yaml` can
  [demand more](CONFIGURATION.md#tls-versions-and-cipher-suites), but not
  less than TLS 1.2 or a cipher suite known to be insecure.
- CAs with a weak key (RSA below 3072 bits, or an elliptic curve below 384,
  such as P-256 and Ed25519) are marked where a connector uses them. They keep
  working.
- Faulty certificate settings never lead to plain HTTP: OpenKCA stops. In the
  setup wizard HTTP is a choice, and what is wrong is shown only with the
  setup token.
- With `https: false` OpenKCA serves plain HTTP for a TLS proxy in front of
  it. A request counts as encrypted only when it came over TLS, or from a
  proxy in `trusted_proxies` with `X-Forwarded-Proto: https`; only then are
  the cookies `Secure` and HSTS sent. Opened directly over plain HTTP, the
  login page warns that the password and the session travel in clear
  text. The client address for the login rate limit and the audit log is
  taken from `X-Forwarded-For` only for requests from `trusted_proxies`
  (the rightmost address that is not one of them), so clients cannot forge
  it.
- An unlock method is used once per login to unwrap the data key; a
  session keeps only the data key in memory and wipes it on logout and
  after the idle timeout (as far as Go allows: the runtime may keep
  copies). Private keys are decrypted in memory only when needed.
- SQLite's `secure_delete` is on, and the file is vacuumed after keys are
  re-encrypted and after items are deleted from the trash, so replaced or
  deleted key blobs do not stay in the file.

## OCSP

- The key in memory that signs OCSP responses is that of a responder
  certificate, which can do nothing else. Someone who takes it can call
  revoked certificates of its CA good until it expires (30 days; a year for
  one issued by hand), but not issue any. Clients do not check whether the
  responder's certificate itself was revoked ("no check"). Its private key
  is stored sealed with the data key.
- Responses are not encrypted and travel over plain HTTP, as is usual; the
  signature protects them. Who sees the traffic sees which certificates are
  asked about.
- Without a nonce, a response can be replayed until its `nextUpdate`, 12
  hours at most. Clients that cannot accept this send a nonce.
- Requests are limited to 16 KiB and 50 certificates. The number of
  signatures made at the same time is limited to the number of processors;
  a client that waits longer than 3 seconds is told to try later. Answers
  without a nonce are made once and kept.
- A certificate that the database does not know is `unknown`, not `good`.

## Audit log

Every database has an audit log in its own file, and the server has one in
`data/.openkca/audit.db` for what happens outside the databases. SQLite
triggers refuse to change or delete entries; that stops mistakes, not
someone who can write the file. Against them:

- **Chain.** Every entry holds the SHA-256 hash of its fields and of the
  entry before it, with consecutive numbers. A changed, removed or inserted
  entry breaks the chain.
- **Seal.** A chain can be computed anew, so every entry of a database is
  also sealed with an HMAC (SHA-256). Its key is random, stored sealed with
  the data key, and in memory only while the database is unlocked.
  "Replace the data key" makes a new one and seals the log again; seals
  that did not fit are kept, so tampering stays visible. Entries written
  while the database is locked (a wrong password) have no seal of their
  own; the next sealed entry covers them through the chain. Entries from
  before 0.24 are covered by the chain only.
- **No action without its entry.** A change and its entry are one
  transaction. A login, an export or a dump goes ahead only once it is
  recorded. When the log cannot be written, for instance because the disk
  is full, these actions are refused. Failures and refusals are recorded as
  well as possible, since there is nothing left to stop.

What "Check integrity" cannot show:

- entries cut off the end together with everything that counts them, or a
  whole file replaced by an older copy;
- changes to the server's log, or to a database, by someone who has the
  key: whoever can unlock a database, or read the background secret in
  `config.yaml`, can seal entries. The server's log has no seal at all,
  since nothing is unlocked while the server runs.

Send the events to a [syslog server](CONFIGURATION.md#audit-log) on another
machine to cover these: its copy has every entry's number and hash.

The CSV export puts an apostrophe before text that a spreadsheet would run
as a formula; JSON Lines has every value unchanged.
