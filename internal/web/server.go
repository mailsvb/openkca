// Package web serves the HTML user interface (server-rendered templates with
// htmx) and wires the server login, database sessions and the data folder.
package web

import (
	"cmp"
	"context"
	"crypto/x509"
	"embed"
	"encoding/pem"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/mailsvb/openkca/internal/acmeserver"
	"github.com/mailsvb/openkca/internal/audit"
	"github.com/mailsvb/openkca/internal/auth"
	"github.com/mailsvb/openkca/internal/background"
	"github.com/mailsvb/openkca/internal/estserver"
	"github.com/mailsvb/openkca/internal/i18n"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/pubserve"
	"github.com/mailsvb/openkca/internal/session"
	"github.com/mailsvb/openkca/internal/store"
	"github.com/mailsvb/openkca/internal/vault"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// The session cookie. Over TLS the __Host- prefix has the browser refuse it
// from anyone but this very host, over TLS: neither a subdomain nor a plain
// HTTP answer can plant or replace it.
const (
	authCookie      = "__Host-okca"
	plainAuthCookie = "okca_auth"
)

// maxLoginForm is the largest form the server login reads, in bytes.
const maxLoginForm = 64 << 10

// Config configures a Server.
type Config struct {
	Store       *store.Store
	Users       *auth.UserStore
	Catalog     *i18n.Catalog
	IdleTimeout time.Duration
	MaxSession  time.Duration // how long a login lasts at most
	// NoDeviceBinding does not bind sessions to their device (package dbsc).
	NoDeviceBinding bool
	MaxUpload       int64 // import size limit in bytes
	Logger          *slog.Logger
	// CRLAlerts returns the published CRLs that expire soon or expired.
	CRLAlerts func() []pubserve.Alert
	// WebAuthn enables security keys and passkeys as unlock methods.
	WebAuthn WebAuthnConfig
	// TrustedProxies are the reverse proxies whose X-Forwarded-For and
	// X-Forwarded-Proto headers name the client and its scheme.
	TrustedProxies []netip.Prefix
	// Background holds the databases open with their keys unlocked;
	// connectors serve only those. nil = none.
	Background *background.Holder
	// ClientCertHeader is the header a trusted proxy passes the client's
	// TLS certificate in (URL-encoded PEM); "" = none.
	ClientCertHeader string
	// ACMEBaseURL begins the URLs of the ACME connectors; "" = the host of
	// each request.
	ACMEBaseURL string
	// Audit is the server's own audit log; nil records nothing.
	Audit *audit.Server
	// Desktop makes this the user interface of the desktop app; nil for a
	// server.
	Desktop *Desktop
	// ConfigFile is the configuration file, which the Background unlock
	// method writes to; "" = that method is not offered.
	ConfigFile string
}

// Server is the HTTP handler.
type Server struct {
	cfg        Config
	store      *store.Store
	users      *auth.UserStore
	auth       *auth.Sessions
	dbs        *session.Manager
	srvLimit   *auth.Limiter // server logins, per client (auth.ClientKey)
	srvAll     *auth.Limiter // server passwords, all clients: slows down, see limitedCheck
	origins    http.CrossOriginProtection
	dbLimit    *auth.Limiter // database passwords, per database
	keyLimit   *auth.Limiter // own key passwords, per database session
	loginSlots chan struct{} // concurrent server password checks
	dh         dhJobs
	inspect    inspectBoards
	webauthn   *webauthn.WebAuthn // nil: security keys and passkeys are off
	passkeys   *auth.PasskeyStore // passkeys and security keys of the server login
	ceremonies ceremonies
	templates  map[string]*template.Template // by language tag
	log        *slog.Logger
	mux        *http.ServeMux
	est        *estserver.Handler  // EST connectors, served without a session
	acme       *acmeserver.Handler // ACME connectors, likewise
	stats      statsCache          // the dashboard's certificate statistics
	proxyWarn  proxyWarnings       // proxies that make connectors refuse requests
	start      startToken          // the desktop app's way in
	bgMu       sync.Mutex          // turning the background on or off (config file)
}

// New builds the server.
func New(cfg Config) (*Server, error) {
	if cfg.IdleTimeout == 0 && cfg.Desktop == nil {
		cfg.IdleTimeout = 30 * time.Minute
	}
	if cfg.MaxSession == 0 && cfg.Desktop == nil {
		cfg.MaxSession = 12 * time.Hour
	}
	if cfg.MaxUpload == 0 {
		cfg.MaxUpload = 256 << 20
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Users == nil || !cfg.Users.Exists() {
		return nil, errors.New("there is no administrator account")
	}
	s := &Server{
		cfg:        cfg,
		store:      cfg.Store,
		users:      cfg.Users,
		auth:       auth.NewSessions(cfg.IdleTimeout),
		dbs:        session.NewManager(cfg.IdleTimeout),
		srvLimit:   auth.NewLimiter(5, time.Minute),
		srvAll:     auth.NewLimiter(30, time.Minute),
		dbLimit:    auth.NewLimiter(5, time.Minute),
		keyLimit:   auth.NewLimiter(5, time.Minute),
		loginSlots: make(chan struct{}, 2),
		log:        cfg.Logger,
	}
	s.dh.m = map[string]*dhBoard{}
	s.inspect.m = map[string]*inspectBoard{}
	if w := cfg.WebAuthn; w.RPID != "" {
		name := w.RPName
		if name == "" {
			name = "OpenKCA"
		}
		wa, err := webauthn.New(&webauthn.Config{RPID: w.RPID, RPDisplayName: name, RPOrigins: w.Origins})
		if err != nil {
			return nil, fmt.Errorf("webauthn: %w", err)
		}
		s.webauthn = wa
	}
	s.passkeys = cfg.Users.Passkeys()
	if s.webauthn != nil {
		passkeys, keys := s.passkeys.Total()
		s.log.Info("webauthn enabled", "rp_id", cfg.WebAuthn.RPID, "origins", strings.Join(cfg.WebAuthn.Origins, " "),
			"server_passkeys", passkeys, "server_security_keys", keys)
	} else if cfg.Desktop == nil {
		s.log.Info("webauthn off: general.webauthn.rp_id is not set; security keys and passkeys are not offered")
	}
	s.est = estserver.New(estserver.Options{Background: cfg.Background, Log: cfg.Logger, ClientIP: clientIP,
		Secure: isSecure, ClientCert: s.clientCert})
	s.acme = acmeserver.New(acmeserver.Options{Background: cfg.Background, Log: cfg.Logger, ClientIP: clientIP,
		Secure: isSecure, BaseURL: cfg.ACMEBaseURL})
	s.auth.Max = cfg.MaxSession
	s.auth.OnEnd = s.serverSessionEnded
	s.dbs.OnEnd = dbSessionEnded
	if err := s.parseTemplates(); err != nil {
		return nil, err
	}
	s.routes()
	return s, nil
}

// Run sweeps idle sessions and does the ACME connectors' background work
// until ctx ends, then closes all databases. It returns once every database
// is closed and the background work has stopped.
func (s *Server) Run(ctx context.Context) {
	go s.runStats(ctx)
	var acme sync.WaitGroup
	acme.Go(func() { s.acme.Run(ctx) })
	defer acme.Wait()
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			s.dbs.CloseAll()
			return
		case <-t.C:
			s.auth.Sweep()
			s.dbs.Sweep()
			s.srvLimit.Sweep()
			s.srvAll.Sweep()
			s.dbLimit.Sweep()
			s.keyLimit.Sweep()
			s.est.Sweep()
			s.acme.Sweep()
			s.ceremonies.sweep()
		}
	}
}

func (s *Server) routes() {
	m := http.NewServeMux()
	// What only the administrator may do.
	admin := func(h http.HandlerFunc) http.HandlerFunc { return s.requireServer(requireAdmin(s, h)) }
	static, _ := fs.Sub(staticFS, "static")
	m.Handle("GET /static/", http.StripPrefix("/static/", staticHandler(http.FileServerFS(static))))
	if s.cfg.Desktop != nil {
		s.desktopRoutes(m)
	} else {
		s.serverRoutes(m, admin)
	}
	m.HandleFunc("GET /{$}", s.requireServer(s.databases))
	m.HandleFunc("POST /stats/refresh", s.requireServer(s.statsRefresh))
	m.HandleFunc("GET /new", admin(s.newDBPage))
	m.HandleFunc("GET /new/{mode}", admin(s.newDBPage))
	m.HandleFunc("POST /{$}", admin(s.createDB))
	m.HandleFunc("POST /import", admin(s.importDB))
	// The tools, outside a database and inside one (where the database
	// stays in the sidebar).
	m.HandleFunc("GET /oid", s.requireServer(s.oidPage))
	m.HandleFunc("GET /db/{name}/oid", s.requireServer(s.requireDB(s.oidPage)))
	for _, base := range []string{"", "/db/{name}"} {
		wrap := s.requireServer
		if base != "" {
			wrap = func(h http.HandlerFunc) http.HandlerFunc { return s.requireServer(s.requireDB(h)) }
		}
		m.HandleFunc("GET "+base+"/inspect", wrap(s.inspectPage))
		m.HandleFunc("POST "+base+"/inspect", wrap(s.inspectUpload))
		m.HandleFunc("POST "+base+"/inspect/clear", wrap(s.inspectClear))
		m.HandleFunc("POST "+base+"/inspect/{id}/password", wrap(s.inspectPassword))
		m.HandleFunc("POST "+base+"/inspect/{id}/remove", wrap(s.inspectRemove))
		m.HandleFunc("GET "+base+"/inspect/{id}/details", wrap(s.inspectDetails))
		m.HandleFunc("GET "+base+"/inspect/{id}/asn1", wrap(s.inspectASN1))
		m.HandleFunc("GET "+base+"/dh", wrap(s.dhPage))
		m.HandleFunc("POST "+base+"/dh", wrap(s.dhStart))
		m.HandleFunc("POST "+base+"/dh/clear", wrap(s.dhRemove))
		m.HandleFunc("POST "+base+"/dh/{id}/remove", wrap(s.dhRemove))
		m.HandleFunc("GET "+base+"/dh/{id}/download", wrap(s.dhDownload))
		m.HandleFunc("GET "+base+"/dh/{id}/status", wrap(s.dhStatusJSON))
	}
	m.HandleFunc("POST /db/{name}/inspect/import", s.requireServer(s.requireDB(s.inspectImport)))
	m.HandleFunc("POST /db/{name}/login", s.requireServer(s.dbLogin))
	m.HandleFunc("POST /db/{name}/logout", s.requireServer(s.requireDBSession(s.dbLogout)))
	m.HandleFunc("GET /db/{name}/converting", s.requireServer(s.requireDBSession(s.convertingPage)))
	m.HandleFunc("GET /db/{name}/restore", s.requireServer(s.requireRestore(s.restorePage)))
	m.HandleFunc("POST /db/{name}/restore", s.requireServer(s.requireRestore(s.restoreWithPassword)))
	m.HandleFunc("GET /db/{name}/restore/done", s.requireServer(s.requireDB(s.restoredPage)))
	m.HandleFunc("GET /db/{name}/{$}", s.requireServer(s.requireDB(s.dbHome)))
	m.HandleFunc("GET /db/{name}/options", s.requireServer(s.requireDB(s.options)))
	m.HandleFunc("GET /db/{name}/trash", s.requireServer(s.requireDB(s.trashPage)))
	m.HandleFunc("POST /db/{name}/trash/empty", s.requireServer(s.requireDB(s.purgeItems)))
	m.HandleFunc("POST /db/{name}/trash/restore", s.requireServer(s.requireDB(s.restoreItems)))
	m.HandleFunc("POST /db/{name}/trash/purge", s.requireServer(s.requireDB(s.purgeItems)))
	m.HandleFunc("GET /db/{name}/audit", s.requireServer(s.requireDB(s.auditPage(s.dbAuditSource))))
	m.HandleFunc("POST /db/{name}/audit/verify", s.requireServer(s.requireDB(s.auditVerify(s.dbAuditSource))))
	m.HandleFunc("POST /db/{name}/audit/export", s.requireServer(s.requireDB(s.auditExport(s.dbAuditSource))))
	m.HandleFunc("GET /db/{name}/item/{id}", s.requireServer(s.requireDB(s.item)))
	m.HandleFunc("GET /db/{name}/item/{id}/menu", s.requireServer(s.requireDB(s.itemMenu)))
	m.HandleFunc("GET /db/{name}/trash/{id}/menu", s.requireServer(s.requireDB(s.trashMenu)))
	m.HandleFunc("POST /db/{name}/item/{id}/check-key", s.requireServer(s.requireDB(s.checkKey)))
	s.blockedRoutes(m)
	m.HandleFunc("GET /db/{name}/{tab}", s.requireServer(s.requireDB(s.list)))
	m.HandleFunc("GET /db/{name}/export", s.requireServer(s.requireDB(s.exportPage)))
	m.HandleFunc("POST /db/{name}/export", s.requireServer(s.requireDB(s.exportSubmit)))
	m.HandleFunc("GET /db/{name}/import", s.requireServer(s.requireDB(s.importPage)))
	m.HandleFunc("POST /db/{name}/import", s.requireServer(s.requireDB(s.importUpload)))
	m.HandleFunc("POST /db/{name}/import/password", s.requireServer(s.requireDB(s.importPassword)))
	m.HandleFunc("POST /db/{name}/import/commit", s.requireServer(s.requireDB(s.importCommit)))
	m.HandleFunc("POST /db/{name}/import/cancel", s.requireServer(s.requireDB(s.importCancel)))
	m.HandleFunc("POST /db/{name}/dump", s.requireServer(s.requireDB(s.dump)))
	m.HandleFunc("POST /db/{name}/options/{key}", s.requireServer(s.requireDB(s.saveSetting)))
	m.HandleFunc("GET /db/{name}/auth", s.requireServer(s.requireDB(s.authStatus)))
	m.HandleFunc("POST /db/{name}/auth", s.requireServer(s.requireDB(s.confirmPassword)))
	m.HandleFunc("POST /db/{name}/expert", s.requireServer(s.requireDB(s.setExpert)))
	m.HandleFunc("POST /db/{name}/delete", s.requireServer(s.requireDB(s.deleteItems)))
	m.HandleFunc("GET /db/{name}/password", s.requireServer(s.requireDB(s.passwordRedirect)))
	m.HandleFunc("GET /db/{name}/methods", s.requireServer(s.requireDB(s.methodsPage)))
	m.HandleFunc("GET /db/{name}/methods/new", s.requireServer(s.requireDB(s.newMethodPage)))
	m.HandleFunc("GET /db/{name}/methods/new/{kind}", s.requireServer(s.requireDB(s.newMethodPage)))
	m.HandleFunc("POST /db/{name}/methods/confirm", s.requireServer(s.requireDB(s.confirmPassword)))
	m.HandleFunc("POST /db/{name}/methods/password", s.requireServer(s.requireDB(s.addPassword)))
	m.HandleFunc("POST /db/{name}/methods/backup-code", s.requireServer(s.requireDB(s.backupCode)))
	m.HandleFunc("POST /db/{name}/methods/rekey", s.requireServer(s.requireDB(s.rekey)))
	m.HandleFunc("POST /db/{name}/methods/{id}/rename", s.requireServer(s.requireDB(s.renameMethod)))
	m.HandleFunc("POST /db/{name}/methods/{id}/password", s.requireServer(s.requireDB(s.changeMethodPassword)))
	m.HandleFunc("POST /db/{name}/methods/{id}/remove", s.requireServer(s.requireDB(s.removeMethod)))
	m.HandleFunc("POST /db/{name}/webauthn/login/begin", s.requireServer(s.webauthnBegin("login")))
	m.HandleFunc("POST /db/{name}/webauthn/login/finish", s.requireServer(s.webauthnLoginFinish))
	m.HandleFunc("POST /db/{name}/webauthn/confirm/begin", s.requireServer(s.requireDB(s.webauthnBegin("confirm"))))
	m.HandleFunc("POST /db/{name}/webauthn/confirm/finish", s.requireServer(s.requireDB(s.webauthnConfirmFinish)))
	m.HandleFunc("POST /db/{name}/webauthn/register/begin", s.requireServer(s.requireOpenDB(s.registerBegin)))
	m.HandleFunc("POST /db/{name}/webauthn/register/finish", s.requireServer(s.requireOpenDB(s.registerFinish)))
	m.HandleFunc("POST /db/{name}/webauthn/register/prf", s.requireServer(s.requireOpenDB(s.registerPRF)))
	m.HandleFunc("POST /db/{name}/webauthn/server/begin", s.requireServer(s.requireDB(s.serverSlotBegin)))
	m.HandleFunc("POST /db/{name}/webauthn/server/finish", s.requireServer(s.requireDB(s.serverSlotFinish)))
	m.HandleFunc("GET /db/{name}/new/keytype", s.requireServer(s.requireDB(s.keyTypePage)))
	m.HandleFunc("GET /db/{name}/new/key", s.requireServer(s.requireDB(s.newKeyPage)))
	m.HandleFunc("POST /db/{name}/new/key", s.requireServer(s.requireDB(s.newKey)))
	m.HandleFunc("GET /db/{name}/new/sshkey", s.requireServer(s.requireDB(s.newSSHKeyPage)))
	m.HandleFunc("POST /db/{name}/new/sshkey", s.requireServer(s.requireDB(s.newSSHKey)))
	m.HandleFunc("GET /db/{name}/item/{id}/ssh", s.requireServer(s.requireDB(s.sshKeyPage)))
	m.HandleFunc("POST /db/{name}/item/{id}/ssh", s.requireServer(s.requireDB(s.sshKeyDownload)))
	m.HandleFunc("GET /db/{name}/new/pgpkey", s.requireServer(s.requireDB(s.newPGPKeyPage)))
	m.HandleFunc("POST /db/{name}/new/pgpkey", s.requireServer(s.requireDB(s.newPGPKey)))
	m.HandleFunc("GET /db/{name}/item/{id}/pgp", s.requireServer(s.requireDB(s.pgpKeyPage)))
	m.HandleFunc("POST /db/{name}/item/{id}/pgp", s.requireServer(s.requireDB(s.pgpKeyDownload)))
	m.HandleFunc("POST /db/{name}/item/{id}/pgp/create", s.requireServer(s.requireDB(s.pgpCreate)))
	m.HandleFunc("POST /db/{name}/item/{id}/pgp/subkey", s.requireServer(s.requireDB(s.pgpAddSubkey)))
	m.HandleFunc("POST /db/{name}/item/{id}/pgp/remove", s.requireServer(s.requireDB(s.pgpRemove)))
	m.HandleFunc("GET /db/{name}/new", s.requireServer(s.requireDB(s.purposePage)))
	m.HandleFunc("GET /db/{name}/create/{profile}", s.requireServer(s.requireDB(s.profilePage)))
	m.HandleFunc("POST /db/{name}/create/{profile}", s.requireServer(s.requireDB(s.profileSubmit)))
	m.HandleFunc("GET /db/{name}/new/{kind}", s.requireServer(s.requireDB(s.editorPage)))
	m.HandleFunc("POST /db/{name}/new/{kind}", s.requireServer(s.requireDB(s.editorSubmit)))
	m.HandleFunc("POST /db/{name}/item/{id}/rename", s.requireServer(s.requireDB(s.renameItem)))
	m.HandleFunc("POST /db/{name}/item/{id}/delete", s.requireServer(s.requireDB(s.deleteItem)))
	m.HandleFunc("POST /db/{name}/item/{id}/signed", s.requireServer(s.requireDB(s.markSigned)))
	m.HandleFunc("POST /db/{name}/item/{id}/extract-key", s.requireServer(s.requireDB(s.extractKey)))
	m.HandleFunc("POST /db/{name}/item/{id}/to-request", s.requireServer(s.requireDB(s.toRequest)))
	m.HandleFunc("POST /db/{name}/item/{id}/key-password", s.requireServer(s.requireDB(s.keyPassword)))
	m.HandleFunc("POST /db/{name}/item/{id}/revoke", s.requireServer(s.requireDB(s.revokeCert)))
	m.HandleFunc("GET /db/{name}/item/{id}/edit", s.requireServer(s.requireDB(s.templateEditPage)))
	m.HandleFunc("POST /db/{name}/item/{id}/duplicate", s.requireServer(s.requireDB(s.duplicateTemplate)))
	m.HandleFunc("POST /db/{name}/item/{id}/to-template", s.requireServer(s.requireDB(s.toTemplate)))
	m.HandleFunc("POST /db/{name}/item/{id}/unrevoke", s.requireServer(s.requireDB(s.unrevokeCert)))
	m.HandleFunc("POST /db/{name}/item/{id}/ca-properties", s.requireServer(s.requireDB(s.caProperties)))
	m.HandleFunc("POST /db/{name}/item/{id}/ocsp", s.requireServer(s.requireDB(s.ocspResponder)))
	m.HandleFunc("GET /db/{name}/item/{id}/revocations", s.requireServer(s.requireDB(s.revocationsPage)))
	m.HandleFunc("POST /db/{name}/item/{id}/revocations", s.requireServer(s.requireDB(s.revocationsSubmit)))
	m.HandleFunc("GET /db/{name}/item/{id}/crl", s.requireServer(s.requireDB(s.crlPage)))
	m.HandleFunc("POST /db/{name}/item/{id}/crl", s.requireServer(s.requireDB(s.crlSubmit)))
	m.HandleFunc("POST /db/{name}/item/{id}/crl/now", s.requireServer(s.requireDB(s.crlNow)))
	m.HandleFunc("GET /db/{name}/item/{id}/renew", s.requireServer(s.requireDB(s.renewPage)))
	m.HandleFunc("POST /db/{name}/item/{id}/renew", s.requireServer(s.requireDB(s.renewSubmit)))
	s.mux = m
}

// serverRoutes are the pages only a server has: the login and the accounts,
// the server's audit log, the connectors and the databases it keeps open.
func (s *Server) serverRoutes(m *http.ServeMux, admin func(http.HandlerFunc) http.HandlerFunc) {
	m.HandleFunc("GET "+HealthPath, healthz)
	m.Handle(estserver.PathPrefix, s.est) // machines: no session, no CSRF
	m.Handle(acmeserver.PathPrefix, s.acme)
	m.HandleFunc("GET "+acmeserver.TermsPath, s.termsPage) // public: ACME clients show it
	m.HandleFunc("GET /login", s.loginPage)
	m.HandleFunc("POST /login", s.login)
	m.HandleFunc("POST /login/passkey/begin", s.passkeyLoginBegin)
	m.HandleFunc("POST /login/passkey/finish", s.passkeyLoginFinish)
	m.HandleFunc("POST /login/passkey/abort", s.passkeyLoginAbort)
	m.HandleFunc("POST /login/key/begin", s.keyLoginBegin)
	m.HandleFunc("POST /login/key/finish", s.keyLoginFinish)
	m.HandleFunc("POST /logout", s.requireLogin(s.logout))
	m.HandleFunc("GET /session", s.sessionStatus) // answers without a session too
	m.HandleFunc("POST "+bindPath, s.deviceBind)
	m.HandleFunc("POST "+refreshPath, s.deviceRefresh)
	m.HandleFunc("POST /session/extend", s.requireLogin(s.sessionExtend))
	m.HandleFunc("POST /session/lock", s.requireLogin(s.sessionLock))
	m.HandleFunc("GET /profile", s.requireServer(s.profile))
	m.HandleFunc("POST /profile/username", admin(s.changeUsername))
	m.HandleFunc("POST /profile/methods/password", s.requireServer(s.setPassword))
	m.HandleFunc("POST /profile/methods/backup-code", s.requireServer(s.accountBackupCode))
	m.HandleFunc("POST /profile/methods/{id}/password", s.requireServer(s.setPassword))
	m.HandleFunc("POST /profile/methods/{id}/rename", s.requireServer(s.accountRename))
	m.HandleFunc("POST /profile/methods/{id}/remove", s.requireServer(s.accountRemove))
	m.HandleFunc("GET /profile/auth", s.requireServer(s.profileAuthStatus))
	m.HandleFunc("POST /profile/auth", s.requireServer(s.profileAuth))
	m.HandleFunc("POST /profile/webauthn/confirm/begin", s.requireServer(s.profileConfirmBegin))
	m.HandleFunc("POST /profile/webauthn/confirm/finish", s.requireServer(s.profileConfirmFinish))
	m.HandleFunc("POST /profile/webauthn/register/begin", s.requireLogin(s.passkeyRegisterBegin))
	m.HandleFunc("POST /profile/webauthn/register/finish", s.requireLogin(s.passkeyRegisterFinish))
	m.HandleFunc("POST /profile/webauthn/register/abort", s.requireLogin(s.passkeyRegisterAbort))
	m.HandleFunc("GET /profile/restore", s.requireAccountRestore(s.accountRestorePage))
	m.HandleFunc("POST /profile/restore", s.requireAccountRestore(s.accountRestoreWithPassword))
	m.HandleFunc("GET /profile/restore/done", s.requireServer(s.accountRestoredPage))
	m.HandleFunc("GET /users", admin(s.usersPage))
	m.HandleFunc("POST /users", admin(s.userCreate))
	m.HandleFunc("GET /users/{id}", admin(s.userPage))
	m.HandleFunc("GET /users/{id}/menu", admin(s.userMenu))
	m.HandleFunc("POST /users/{id}/rename", admin(s.userRename))
	m.HandleFunc("POST /users/{id}/reset", admin(s.userReset))
	m.HandleFunc("POST /users/{id}/passkeys/remove", admin(s.userPasskeysRemove))
	m.HandleFunc("POST /users/{id}/sessions/end", admin(s.userSessionsEnd))
	m.HandleFunc("POST /users/{id}/deactivate", admin(s.userDeactivate))
	m.HandleFunc("POST /users/{id}/activate", admin(s.userActivate))
	m.HandleFunc("POST /users/{id}/delete", admin(s.userDelete))
	m.HandleFunc("GET /welcome", s.welcomePage) // the one-time link of a new user
	m.HandleFunc("POST /welcome", s.welcome)
	// Pages of their own until 0.25, now sections of the profile.
	m.Handle("GET /sessions", http.RedirectHandler("/profile#sessions", http.StatusSeeOther))
	m.Handle("GET /passkeys", http.RedirectHandler("/profile#methods", http.StatusSeeOther))
	m.HandleFunc("POST /sessions/{id}/end", s.requireServer(s.sessionsEnd))
	m.HandleFunc("POST /sessions/end-others", s.requireServer(s.sessionsEnd))
	m.HandleFunc("POST /passkeys/upgrade/begin", s.requireServer(s.passkeyUpgradeBegin))
	m.HandleFunc("POST /passkeys/upgrade/finish", s.requireServer(s.passkeyUpgradeFinish))
	m.HandleFunc("GET /events", admin(s.auditPage(s.serverAuditSource)))
	m.HandleFunc("POST /events/verify", admin(s.auditVerify(s.serverAuditSource)))
	m.HandleFunc("POST /events/export", admin(s.auditExport(s.serverAuditSource)))
	m.HandleFunc("GET /db/{name}/connectors/{id}/menu", s.requireServer(s.requireDB(s.connectorMenu)))
	m.HandleFunc("GET /db/{name}/connectors", s.requireServer(s.requireDB(s.connectorList)))
	for _, t := range connectorTypes {
		m.HandleFunc("GET /db/{name}/connectors/new/"+t, s.requireServer(s.requireDB(s.connectorNew(t))))
		m.HandleFunc("POST /db/{name}/connectors/new/"+t, s.requireServer(s.requireDB(s.connectorCreate(t))))
	}
	m.HandleFunc("POST /db/{name}/connectors/delete", s.requireServer(s.requireDB(s.connectorsDelete)))
	m.HandleFunc("GET /db/{name}/connectors/{id}", s.requireServer(s.requireDB(s.connectorView)))
	s.acmeRoutes(m)
	m.HandleFunc("GET /db/{name}/connectors/{id}/edit", s.requireServer(s.requireDB(s.connectorEdit)))
	m.HandleFunc("POST /db/{name}/connectors/{id}/edit", s.requireServer(s.requireDB(s.connectorSave)))
	m.HandleFunc("POST /db/{name}/connectors/{id}/toggle", s.requireServer(s.requireDB(s.connectorToggle)))
	m.HandleFunc("POST /db/{name}/connectors/{id}/password", s.requireServer(s.requireDB(s.connectorPassword)))
	m.HandleFunc("POST /db/{name}/connectors/{id}/delete", s.requireServer(s.requireDB(s.connectorDelete)))
	m.HandleFunc("POST /db/{name}/methods/background", admin(s.requireDB(s.addBackground)))
	m.HandleFunc("POST /db/{name}/methods/background/stop", admin(s.requireDB(s.stopBackground)))
}

// withPeer records the request's client in its context.
func (s *Server) withPeer(r *http.Request) *http.Request {
	ip, secure := s.peer(r)
	return r.WithContext(context.WithValue(r.Context(), ctxPeer, peerInfo{ip, secure}))
}

// ESTHandler serves only the EST connectors, for a listener of their own.
func (s *Server) ESTHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if !strings.HasPrefix(r.URL.Path, estserver.PathPrefix) {
			http.NotFound(w, r)
			return
		}
		r = s.withPeer(r)
		s.warnProxy(r)
		s.est.ServeHTTP(w, r)
	})
}

// clientCert returns the client's TLS certificate: the one presented to
// OpenKCA, else the one a trusted proxy passed in the configured header
// as URL-encoded PEM. nil when there is none.
func (s *Server) clientCert(r *http.Request) *x509.Certificate {
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		return r.TLS.PeerCertificates[0]
	}
	hdr := s.cfg.ClientCertHeader
	if hdr == "" || !s.trusted(remoteIP(r)) {
		return nil
	}
	v := r.Header.Get(hdr)
	if v == "" {
		return nil
	}
	if u, err := url.QueryUnescape(v); err == nil {
		v = u
	}
	b, _ := pem.Decode([]byte(v))
	if b == nil || b.Type != "CERTIFICATE" {
		return nil
	}
	c, err := pki.ParseCertificate(b.Bytes)
	if err != nil {
		return nil
	}
	return c
}

// ServeHTTP answers a request.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Desktop != nil {
		s.serveDesktop(w, r)
		return
	}
	s.serve(w, r)
}

// serve applies the security headers to every response.
func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	r = s.withPeer(r)
	s.warnProxy(r)
	secure := isSecure(r)
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "+
		"form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'")
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	if secure {
		h.Set("Strict-Transport-Security", "max-age=31536000")
	}
	if !strings.HasPrefix(r.URL.Path, "/static/") {
		h.Set("Cache-Control", "no-store")
	}
	// Another website must not send forms here, not even to the login, which
	// has no CSRF token: it could use up a user's login attempts. EST and
	// ACME clients are no browsers.
	if !strings.HasPrefix(r.URL.Path, estserver.PathPrefix) && !strings.HasPrefix(r.URL.Path, acmeserver.PathPrefix) {
		if err := s.origins.Check(r); err != nil {
			s.log.Warn("request from another website refused", "path", r.URL.Path, "origin", r.Header.Get("Origin"),
				"host", r.Host, "ip", clientIP(r))
			http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
			return
		}
	}
	if r.Method == http.MethodPost {
		w = &activityWriter{ResponseWriter: w, r: r}
	}
	s.mux.ServeHTTP(w, r)
}

// serverSessionEnded ends what belongs to a server session. A user who
// signs out is recorded where that happens.
func (s *Server) serverSessionEnded(ss *auth.ServerSession, reason string) {
	s.dbs.EndServer(ss.ID, reason)
	s.inspect.end(ss.ID)
	s.dh.end(ss.ID)
	if reason != auth.EndLogout {
		ctx := audit.WithActor(audit.WithClient(context.Background(), ss.Client), s.actor(ss))
		s.auditServer(ctx, "server.logout", reason)
	}
}

// dbSessionEnded records in a database's audit log that a user closed it,
// or that it was closed for them.
func dbSessionEnded(ds *session.Session, reason string) {
	actor, client := ds.User()
	ds.Handle.Audit(audit.WithActor(audit.WithClient(context.Background(), client), actor), "database.lock", 0, reason)
}

type ctxKey int

const (
	ctxServer ctxKey = iota
	ctxDB
	ctxPeer
)

// peerInfo is the client of a request, as ServeHTTP worked it out.
type peerInfo struct {
	ip     string
	secure bool // it reached OpenKCA, or the proxy in front, over TLS
}

// actor names who acts in a server session, for the audit log: the user,
// as they are called now, and how they signed in.
func (s *Server) actor(ss *auth.ServerSession) string { return s.actorOf(ss.Login) }

func (s *Server) actorOf(l auth.Login) string {
	name := l.Name
	if u, ok := s.users.ByID(l.User); ok {
		name = u.Username
	}
	return name + " (" + l.Method + ")"
}

func serverSession(r *http.Request) *auth.ServerSession {
	ss, _ := r.Context().Value(ctxServer).(*auth.ServerSession)
	return ss
}

// withoutSession is a context of a request whose session has just ended.
func withoutSession(ctx context.Context) context.Context {
	return context.WithValue(ctx, ctxServer, (*auth.ServerSession)(nil))
}

func dbSession(r *http.Request) *session.Session {
	ds, _ := r.Context().Value(ctxDB).(*session.Session)
	return ds
}

// clientIP returns the address of the request's client.
func clientIP(r *http.Request) string {
	if p, ok := r.Context().Value(ctxPeer).(peerInfo); ok {
		return p.ip
	}
	return remoteIP(r)
}

// clientKey is what the client's failed logins count under.
func clientKey(r *http.Request) string { return auth.ClientKey(clientIP(r)) }

// isSecure reports whether the client sent the request over TLS.
func isSecure(r *http.Request) bool {
	if p, ok := r.Context().Value(ctxPeer).(peerInfo); ok {
		return p.secure
	}
	return r.TLS != nil
}

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// peer returns the client's address and whether it used TLS. A request
// from a trusted proxy comes from the rightmost address in X-Forwarded-For
// that is not a trusted proxy itself, and used TLS when the first
// X-Forwarded-Proto, set by the proxy the client connected to, is https.
// Anyone else's forwarding headers are ignored: they could be forged.
func (s *Server) peer(r *http.Request) (string, bool) {
	ip, secure := remoteIP(r), r.TLS != nil
	if !s.trusted(ip) {
		return ip, secure
	}
	if proto := r.Header.Get("X-Forwarded-Proto"); proto != "" {
		first, _, _ := strings.Cut(proto, ",")
		secure = strings.EqualFold(strings.TrimSpace(first), "https")
	}
	var hops []string
	for _, v := range r.Header.Values("X-Forwarded-For") {
		hops = append(hops, strings.Split(v, ",")...)
	}
	for i := len(hops) - 1; i >= 0; i-- {
		hop := strings.TrimSpace(hops[i])
		if _, err := netip.ParseAddr(hop); err != nil {
			break
		}
		ip = hop
		if !s.trusted(hop) {
			break
		}
	}
	return ip, secure
}

func (s *Server) trusted(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, p := range s.cfg.TrustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func isHTMX(r *http.Request) bool { return r.Header.Get("HX-Request") == "true" }

// requireLogin enforces the server login and, for state-changing requests,
// the CSRF token. It lets sessions pass that have to restore their account
// first: use requireServer unless the handler deals with those.
func (s *Server) requireLogin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ss := s.session(r, true)
		if ss == nil {
			switch {
			case s.cfg.Desktop != nil:
				desktopRefused(w)
			case isHTMX(r): // app.js asks to sign in over the page instead
				w.Header().Set("HX-Redirect", "/login")
				w.WriteHeader(http.StatusUnauthorized)
			case r.Method == http.MethodGet:
				http.Redirect(w, r, withNext("/login", hereURI(r)), http.StatusSeeOther)
			case wantsJSON(r):
				s.jsonError(w, r, http.StatusUnauthorized, "session.ended")
			default: // a form sent without app.js, which checks first
				p := s.loginForm(r, "")
				p.Error = "session.ended.form"
				s.render(w, r, http.StatusUnauthorized, "login", p)
			}
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			token := r.Header.Get("X-CSRF-Token")
			// Uploads must send the header (htmx does): parsing a multipart
			// body here would spool it to the system temp folder.
			if token == "" && !strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/") {
				token = r.PostFormValue("csrf")
			}
			if !ss.CSRFOK(token) {
				http.Error(w, "invalid CSRF token", http.StatusForbidden)
				return
			}
		}
		ctx := audit.WithActor(audit.WithClient(context.WithValue(r.Context(), ctxServer, ss), clientIP(r)), s.actor(ss))
		next(w, r.WithContext(ctx))
	}
}

// requireAdmin refuses everybody but the administrator.
func requireAdmin(s *Server, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if u := s.currentUser(r); !u.Admin() {
			s.log.Warn("refused: only for the administrator", "user", u.Username, "method", r.Method, "path", r.URL.Path, "ip", clientIP(r))
			if wantsJSON(r) {
				s.jsonError(w, r, http.StatusForbidden, "error.forbidden")
				return
			}
			s.render(w, r, http.StatusForbidden, "error", &page{Title: "error.forbidden.title", Error: "error.forbidden"})
			return
		}
		next(w, r)
	}
}

// currentUser returns who is signed in, an empty user (with no role) for
// nobody.
func (s *Server) currentUser(r *http.Request) auth.User {
	ss := serverSession(r)
	if ss == nil {
		return auth.User{}
	}
	u, _ := s.users.ByID(ss.User)
	return u
}

// requireDBSession finds the server session's session on the database, also
// while the database is still being converted.
func (s *Server) requireDBSession(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		ds := s.dbs.Get(serverSession(r).ID, name)
		if ds == nil {
			if strings.Contains(r.URL.Path, "/webauthn/") { // sent by a script
				s.jsonError(w, r, http.StatusUnauthorized, "methods.error.closed")
				return
			}
			target := "/?db=" + url.QueryEscape(name)
			if isHTMX(r) {
				w.Header().Set("HX-Redirect", target)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if r.Method == http.MethodGet {
				target = withNext(target, hereURI(r))
			}
			http.Redirect(w, r, target, http.StatusSeeOther)
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), ctxDB, ds))
		if ds.Handle != nil && ds.Handle.ReadOnly && !readOnlyAllows(r) {
			s.refuseReadOnly(w, r)
			return
		}
		next(w, r)
	}
}

// requireDB is what everything in a database goes through: a session opened
// with the backup code is held at the page that restores the access until
// it has done so.
func (s *Server) requireDB(next http.HandlerFunc) http.HandlerFunc {
	return s.requireOpenDB(func(w http.ResponseWriter, r *http.Request) {
		if ds := dbSession(r); ds.Restoring() {
			s.restoreAt(w, r, dbPath(ds.DBName)+"restore", "restore.first")
			return
		}
		next(w, r)
	})
}

// requireRestore is for the page that restores the access, and only for
// sessions opened with the backup code.
func (s *Server) requireRestore(next http.HandlerFunc) http.HandlerFunc {
	return s.requireOpenDB(func(w http.ResponseWriter, r *http.Request) {
		if ds := dbSession(r); !ds.Restoring() {
			// Restored just now (a form sent twice), or an old link.
			http.Redirect(w, r, dbPath(ds.DBName)+"restore/done", http.StatusSeeOther)
			return
		}
		next(w, r)
	})
}

// requireOpenDB is requireDBSession for sessions that have their keyring: a
// session whose database is still being converted is sent to the progress
// page. It lets sessions pass that are restoring the access: use requireDB
// unless the handler deals with those.
func (s *Server) requireOpenDB(next http.HandlerFunc) http.HandlerFunc {
	return s.requireDBSession(func(w http.ResponseWriter, r *http.Request) {
		ds := dbSession(r)
		if !ds.Ready() {
			target := dbPath(ds.DBName) + "converting"
			if isHTMX(r) {
				w.Header().Set("HX-Redirect", target)
				w.WriteHeader(http.StatusConflict)
				return
			}
			http.Redirect(w, r, target, http.StatusSeeOther)
			return
		}
		next(w, r)
	})
}

// sessionCookie names the session cookie of a request's scheme.
func sessionCookie(r *http.Request) string {
	if isSecure(r) {
		return authCookie
	}
	return plainAuthCookie
}

// sessionToken returns the token the browser sent, "" for none.
func sessionToken(r *http.Request) string {
	if c, err := r.Cookie(sessionCookie(r)); err == nil {
		return c.Value
	}
	return ""
}

// setCookie sets a session cookie, Secure unless the client uses plain
// HTTP (general.https: false without a TLS proxy in front).
func (s *Server) setCookie(w http.ResponseWriter, r *http.Request, name, value, path string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: path, MaxAge: maxAge,
		HttpOnly: true, Secure: isSecure(r), SameSite: http.SameSiteStrictMode})
}

// loginForm is the server login page; it leads to next, "" for the start
// page.
func (s *Server) loginForm(r *http.Request, next string) *page {
	return &page{Title: "login.title", Data: map[string]any{"Insecure": !isSecure(r), "Passkeys": s.passkeyLogin(),
		"SecurityKeys": s.keyLogin(), "BackupCodes": s.codeLogin(), "Next": next}}
}

func dbPath(name string) string { return "/db/" + name + "/" }

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	next := safeNext(r.URL.Query().Get("next"), "/")
	if s.session(r, true) != nil {
		http.Redirect(w, r, cmp.Or(next, "/"), http.StatusSeeOther)
		return
	}
	s.render(w, r, http.StatusOK, "login", s.loginForm(r, next))
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	// The dialog over a page whose session ended asks for JSON.
	username, withCode := "", false
	refuse := func(status int, key, next string) {
		if wantsJSON(r) {
			s.jsonError(w, r, status, key)
			return
		}
		p := s.loginForm(r, next)
		p.Error, p.Data["Username"] = key, username
		p.Data["CodeOpen"] = withCode
		s.render(w, r, status, "login", p)
	}
	// Nobody is signed in yet: refuse before reading the form, and read no
	// more than a login needs (a larger multipart form would be spooled
	// to the system temp folder).
	if s.srvLimit.Blocked(clientKey(r)) {
		refuse(http.StatusTooManyRequests, "login.error.ratelimit", "")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxLoginForm)
	next := safeNext(r.PostFormValue("next"), "/")
	pw := []byte(r.PostFormValue("password"))
	defer clear(pw)
	username = strings.TrimSpace(r.PostFormValue("username"))
	if len(username) > 4*auth.MaxUsername {
		username = ""
	}
	if withCode = r.PostFormValue("method") == "backup_code"; withCode {
		l, key, status := s.loginWithCode(r, username)
		if key != "" {
			refuse(status, key, next)
			return
		}
		if s.startSession(w, r, l, l.Method) == nil {
			refuse(http.StatusInternalServerError, "login.error.audit", next)
			return
		}
		http.Redirect(w, r, profileBase+"/restore", http.StatusSeeOther)
		return
	}
	u, key, status := s.checkLogin(r, username, pw)
	if key != "" {
		refuse(status, key, next)
		return
	}
	ss := s.startServerSession(w, r, u, "password", nil)
	if ss == nil {
		refuse(http.StatusInternalServerError, "login.error.audit", next)
		return
	}
	// The password was just typed: the browser's password manager may now
	// add a passkey without asking for it again (an automatic upgrade).
	ss.OfferUpgrade(upgradeWindow)
	next = cmp.Or(next, "/")
	if wantsJSON(r) {
		s.writeJSON(w, http.StatusOK, map[string]string{"redirect": next})
		return
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

// startServerSession logs the user u in after a password, passkey or
// security key (k). It returns nil when the login cannot be recorded in the
// audit log: then there is none.
func (s *Server) startServerSession(w http.ResponseWriter, r *http.Request, u auth.User, method string, k *auth.Passkey) *auth.ServerSession {
	l := auth.Login{User: u.ID, Name: u.Username, Method: method}
	if k != nil {
		l.Method, l.Passkey = keyText(k), k.ID
	}
	return s.startSession(w, r, l, method)
}

// startSession is startServerSession for the login l; method is its kind,
// for the log.
func (s *Server) startSession(w http.ResponseWriter, r *http.Request, l auth.Login, method string) *auth.ServerSession {
	l.Client, l.Agent = clientIP(r), userAgent(r)
	if err := s.auditServerAs(r, l, "server.login", l.Method); err != nil {
		return nil
	}
	// A fresh ID on every login (session fixation).
	if old := s.auth.Look(sessionToken(r)); old != nil {
		s.auth.End(old.ID)
	}
	ss, token := s.auth.Create(l)
	s.setCookie(w, r, sessionCookie(r), token, "/", 0)
	s.offerDevice(w, r, ss)
	s.log.Info("server login", "ip", l.Client, "username", l.Name, "method", method, "with", l.Method)
	if !l.Restoring() && s.cfg.Desktop == nil {
		if err := s.users.SignedIn(l.User, method == "password"); err != nil {
			s.log.Error("saving the users", "err", err)
		}
	}
	return ss
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	s.signOut(w, r, "")
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// signOut ends the request's session; detail is for the audit log. It goes
// through also when that cannot be written.
func (s *Server) signOut(w http.ResponseWriter, r *http.Request, detail string) {
	s.auditServer(r.Context(), "server.logout", detail)
	ss := serverSession(r)
	s.auth.End(ss.ID)
	s.setCookie(w, r, sessionCookie(r), "", "/", -1)
	if ss.Device.ID() != "" {
		s.setCookie(w, r, deviceCookie, "", "/", -1)
	}
}

func (s *Server) databases(w http.ResponseWriter, r *http.Request) {
	side := s.sideNav(r)
	see := s.visible(r)
	bgDBs, bgConns := s.backgroundCounts(r.Context(), see)
	p := &page{Title: "home.title", Side: side, Data: map[string]any{
		"Count": len(side.Databases), "OpenCount": len(side.Open),
		"BackgroundCount": bgDBs, "ConnectorCount": bgConns,
		"CRLAlerts": s.crlAlerts(see), "Stats": s.stats.get().view(see),
		"BackgroundFailures": slices.DeleteFunc(slices.Clone(s.cfg.Background.Failures()), func(f background.Failure) bool { return !see(f.Name) }),
	}}
	q := r.URL.Query()
	if e := q.Get("error"); strings.HasPrefix(e, "dblogin.error.") && side.DialogError == "" {
		p.Error = e
	}
	if q.Get("notice") == "created" {
		p.Notice, p.NoticeArg = "databases.notice.created", q.Get("name")
	}
	s.render(w, r, http.StatusOK, "databases", p)
}

// crlAlert is a published CRL that expires soon or expired, for display.
type crlAlert struct {
	pubserve.Alert
	DBLabel string
}

// visible says of which databases the start page tells more than the name:
// all for the administrator, those open in this session for a manager.
func (s *Server) visible(r *http.Request) func(name string) bool {
	if s.currentUser(r).Admin() {
		return func(string) bool { return true }
	}
	id := serverSession(r).ID
	open := s.dbs.OpenDatabases(id)
	return func(name string) bool {
		if !open[name] {
			return false
		}
		ds := s.dbs.Look(id, name)
		return ds != nil && !ds.Restoring()
	}
}

func (s *Server) crlAlerts(see func(name string) bool) []crlAlert {
	if s.cfg.CRLAlerts == nil {
		return nil
	}
	var out []crlAlert
	for _, a := range s.cfg.CRLAlerts() {
		if !see(a.DB) {
			continue
		}
		label := a.DB
		if c, ok := s.store.ConfiguredDB(a.DB); ok {
			label = c.Label
		}
		out = append(out, crlAlert{a, label})
	}
	return out
}

func (s *Server) dbLogin(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	next := ""
	back := func(key string) {
		if wantsJSON(r) {
			s.jsonError(w, r, http.StatusUnprocessableEntity, key)
			return
		}
		http.Redirect(w, r, withNext("/?db="+url.QueryEscape(name)+"&error="+key, next), http.StatusSeeOther)
	}
	opened := func(target string) {
		if wantsJSON(r) {
			s.writeJSON(w, http.StatusOK, map[string]string{"redirect": target})
			return
		}
		http.Redirect(w, r, target, http.StatusSeeOther)
	}
	// Count the attempt before the (slow) check, as for the server login.
	if !s.dbLimit.Take(name) {
		back("dblogin.error.ratelimit")
		return
	}
	openErr := func(err error) {
		s.log.Warn("database open failed", "db", name, "err", err)
		if errors.Is(err, pki.ErrWrongPassword) {
			s.log.Warn("database login failed", "db", name, "ip", clientIP(r))
			back("dblogin.error.password")
			return
		}
		s.dbLimit.Forgive(name) // nobody guessed anything
		back(openErrorKey(err))
	}
	next = safeNext(r.PostFormValue("next"), dbPath(name))
	pw := []byte(r.PostFormValue("password"))
	defer clear(pw)
	if r.PostFormValue("method") == "backup_code" && !s.store.NeedsImport(name) {
		h, err := s.store.Acquire(r.Context(), name)
		if err != nil {
			openErr(err)
			return
		}
		kr, m, err := h.UnlockBackupCode(r.Context(), r.PostFormValue("code"))
		if err != nil {
			if errors.Is(err, pki.ErrWrongPassword) {
				h.AuditFailure(r.Context(), "database.unlock_failed", 0, "backup code")
				s.log.Warn("database login with the backup code failed", "db", name, "ip", clientIP(r))
				h.Release()
				back("dblogin.error.code")
				return
			}
			h.Release()
			openErr(err)
			return
		}
		s.dbLimit.Reset(name)
		if !s.openSession(r, name, h, kr, m) {
			back("dblogin.error.audit")
			return
		}
		if h.ReadOnly {
			opened(cmp.Or(next, dbPath(name)))
			return
		}
		opened(dbPath(name) + "restore")
		return
	}
	if s.store.NeedsImport(name) {
		// An XCA file is imported into a new OpenKCA
		// database in the background; the session waits for it on the
		// progress page.
		conv, err := s.store.StartImport(r.Context(), name, pw, vault.Default)
		if err != nil {
			if errors.Is(err, pki.ErrWrongPassword) {
				s.auditServerFailure(r, "server.database_import", name+": wrong database password")
			}
			openErr(err)
			return
		}
		s.dbLimit.Reset(name)
		s.log.Info("database import started", "file", name, "ip", clientIP(r))
		s.dbs.Create(serverSession(r).ID, name, nil, nil, conv)
		opened(dbPath(name) + "converting")
		return
	}
	h, err := s.store.Acquire(r.Context(), name)
	if err != nil {
		openErr(err)
		return
	}
	kr, m, err := h.UnlockPassword(r.Context(), pw)
	if err != nil {
		if errors.Is(err, pki.ErrWrongPassword) {
			h.AuditFailure(r.Context(), "database.unlock_failed", 0, "password")
		}
		h.Release()
		openErr(err)
		return
	}
	s.dbLimit.Reset(name)
	if !s.openSession(r, name, h, kr, m) {
		back("dblogin.error.audit")
		return
	}
	opened(cmp.Or(next, dbPath(name)))
}

// openErrorKey is the message for a database that cannot be opened,
// whatever its password.
func openErrorKey(err error) string {
	switch {
	case errors.Is(err, store.ErrLocked):
		return "dblogin.error.locked"
	case errors.Is(err, os.ErrNotExist):
		return "dblogin.error.missing"
	}
	return "dblogin.error.unsupported"
}

// convertingPage shows the progress of an import; htmx polls it. When
// the import has finished, the browser gets a session on the new OpenKCA
// database and continues there; when it failed, the session ends.
func (s *Server) convertingPage(w http.ResponseWriter, r *http.Request) {
	ds := dbSession(r)
	if ds.Ready() {
		s.redirect(w, r, dbPath(ds.DBName))
		return
	}
	conv := ds.Conversion()
	failed := func() {
		s.dbs.End(ds.ID, "import failed")
		s.redirect(w, r, "/?db="+url.QueryEscape(ds.DBName)+"&error=dblogin.error.upgrade")
	}
	if conv == nil {
		failed()
		return
	}
	// Small databases import in well under a second: wait a moment
	// instead of showing the progress page at once.
	wait := time.NewTimer(time.Second)
	defer wait.Stop()
	select {
	case <-conv.Finished():
	case <-wait.C:
	}
	select {
	case <-conv.Finished():
		kr, rep, err := conv.Result()
		if err != nil {
			failed()
			return
		}
		h, err := s.store.Acquire(r.Context(), rep.Target)
		if err != nil {
			kr.Wipe()
			s.log.Error("opening the imported database failed", "db", rep.Target, "err", err)
			failed()
			return
		}
		if err = h.OpenAudit(r.Context(), kr); err == nil {
			err = h.Audit(r.Context(), "database.unlock", 0, "imported from "+ds.DBName)
		}
		if err != nil {
			kr.Wipe()
			h.Release()
			failed()
			return
		}
		s.dbs.End(ds.ID, "imported")
		nds := s.dbs.Create(serverSession(r).ID, rep.Target, h, kr, nil)
		nds.SetUser(s.actor(serverSession(r)), clientIP(r))
		nds.Confirm() // the password was typed when the import began
		q := ""
		if n := rep.OwnPassLegacy + rep.Unopened; n > 0 {
			q = "?notice=converted.ownpass&n=" + strconv.Itoa(n)
		}
		s.redirect(w, r, dbPath(rep.Target)+"keys"+q)
		return
	default:
	}
	done, total := conv.Progress()
	s.render(w, r, http.StatusOK, "converting", &page{Title: "converting.title",
		Data: map[string]any{"Name": ds.DBName, "Done": done, "Total": total, "fragment": "convstatus"}})
}

// redirect sends the browser on, with HX-Redirect for htmx requests.
func (s *Server) redirect(w http.ResponseWriter, r *http.Request, target string) {
	if isHTMX(r) {
		w.Header().Set("HX-Redirect", target)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func (s *Server) dbLogout(w http.ResponseWriter, r *http.Request) {
	ds := dbSession(r)
	s.dbs.End(ds.ID, "closed")
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) dbHome(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, dbPath(r.PathValue("name"))+"certs", http.StatusSeeOther)
}

func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	s.log.Error("request failed", "path", r.URL.Path, "err", err)
	s.render(w, r, http.StatusInternalServerError, "error", &page{Title: "error.title", Error: "error.internal"})
}

// upgradeWindow is how long after a login with the password the
// browser may add a passkey without typing it again (a variable for
// tests).
var upgradeWindow = 2 * time.Minute

// slowLogin is how much longer a check of the password takes while
// many of them fail (a variable for tests).
var slowLogin = time.Second
