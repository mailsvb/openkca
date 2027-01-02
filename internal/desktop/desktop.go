// Package desktop runs OpenKCA inside the desktop app: the same pages as on
// the server, on an address of this computer that only the app's window can
// use (web.Desktop). Everything in it ends with the app.
package desktop

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/mailsvb/openkca/internal/auth"
	"github.com/mailsvb/openkca/internal/background"
	"github.com/mailsvb/openkca/internal/i18n"
	"github.com/mailsvb/openkca/internal/store"
	"github.com/mailsvb/openkca/internal/web"
)

// Folder returns the app's own folder: %LOCALAPPDATA%\OpenKCA on Windows,
// ~/Library/Application Support/OpenKCA on macOS.
func Folder() (string, error) {
	// Not %APPDATA% on Windows: it may be copied from computer to computer.
	dir := os.Getenv("LOCALAPPDATA")
	if runtime.GOOS != "windows" || dir == "" {
		var err error
		if dir, err = os.UserConfigDir(); err != nil {
			return "", err
		}
	}
	return filepath.Join(dir, "OpenKCA"), nil
}

const (
	dataDir  = "data"        // the databases
	logFile  = "openkca.log" // what the server writes to its console
	portFile = "port"
	maxLog   = 1 << 20 // a larger log file starts anew, in bytes
)

// Options are what the app does for the pages.
type Options struct {
	Folder  string // the app's own folder, see Folder; it is created
	Version string
	// Save, Print and Failed are those of web.Desktop.
	Save   func(name string) (path string, err error)
	Print  func()
	Failed func(err error)
	// Handler, if set, wraps what serves the pages (tests).
	Handler func(pages http.Handler) http.Handler
}

// App is OpenKCA running for the app's window.
type App struct {
	URL string // what the window opens, good once

	log     *slog.Logger
	logs    io.Closer
	stop    context.CancelFunc
	ran     chan struct{} // Run of the web server ended: the databases are closed
	http    *http.Server
	holder  *background.Holder
	running bool // Run of the web server began
}

// Start runs OpenKCA until Close.
func Start(o Options) (*App, error) {
	if err := os.MkdirAll(o.Folder, 0o700); err != nil {
		return nil, err
	}
	a := &App{ran: make(chan struct{})}
	a.openLog(filepath.Join(o.Folder, logFile))
	if err := a.start(o); err != nil {
		a.log.Error("starting failed", "err", err)
		a.close()
		return nil, err
	}
	return a, nil
}

func (a *App) start(o Options) error {
	st, err := store.New(filepath.Join(o.Folder, dataDir))
	if err != nil {
		return err
	}
	cat, err := i18n.Load()
	if err != nil {
		return err
	}
	cat.Variant = "desktop"
	ctx, stop := context.WithCancel(context.Background())
	a.stop = stop
	// Without databases: the app opens none by itself.
	if a.holder, err = background.Open(ctx, st, nil, nil); err != nil {
		return err
	}
	ln, err := listen(filepath.Join(o.Folder, portFile))
	if err != nil {
		return fmt.Errorf("the app's own address on this computer: %w", err)
	}
	srv, err := web.New(web.Config{Store: st, Users: auth.LocalUsers(userName()), Catalog: cat, NoDeviceBinding: true,
		Logger: a.log, Background: a.holder,
		Desktop: &web.Desktop{Addr: ln.Addr().String(), Save: o.Save, Print: o.Print, Failed: o.Failed}})
	if err != nil {
		ln.Close()
		return err
	}
	go func() { srv.Run(ctx); close(a.ran) }()
	a.running = true
	var h http.Handler = srv
	if o.Handler != nil {
		h = o.Handler(srv)
	}
	a.http = &http.Server{Handler: h,
		ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 64 << 10, ErrorLog: slog.NewLogLogger(a.log.Handler(), slog.LevelWarn)}
	go func() {
		if err := a.http.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			a.log.Error("the app's own server ended", "err", err)
		}
	}()
	a.URL = srv.DesktopURL()
	a.log.Info("OpenKCA started", "version", o.Version, "addr", ln.Addr(), "data", st.Dir)
	return nil
}

// Log is where the app writes what happens.
func (a *App) Log() *slog.Logger { return a.log }

// Close closes the databases, wipes their keys from memory and stops.
func (a *App) Close() {
	a.log.Info("OpenKCA ends")
	a.close()
}

func (a *App) close() {
	if a.http != nil {
		// A page still loading has a moment to finish.
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		if a.http.Shutdown(ctx) != nil {
			a.http.Close()
		}
		cancel()
	}
	if a.stop != nil {
		a.stop()
	}
	if a.running {
		<-a.ran
	}
	if a.holder != nil {
		a.holder.Close()
	}
	if a.logs != nil {
		a.logs.Close()
	}
}

// openLog writes the log to path: the app has no console.
func (a *App) openLog(path string) {
	mode := os.O_APPEND
	if fi, err := os.Stat(path); err == nil && fi.Size() > maxLog {
		mode = os.O_TRUNC
	}
	var w io.Writer = os.Stderr
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|mode, 0o600)
	if err == nil {
		w, a.logs = f, f
	}
	a.log = slog.New(slog.NewTextHandler(w, nil))
	slog.SetDefault(a.log)
	if err != nil {
		a.log.Warn("the log file cannot be written", "err", err)
	}
}

// listen listens on this computer only, on the port of the last time if it
// is free: the window keeps what it stores for an address, such as light or
// dark, only for that port.
func listen(path string) (net.Listener, error) {
	if b, err := os.ReadFile(path); err == nil {
		if port, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 16); err == nil && port >= 1024 {
			if ln, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.FormatUint(port, 10))); err == nil {
				return ln, nil
			}
		}
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	os.WriteFile(path, []byte(strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)), 0o600) // else another one next time
	return ln, nil
}

// userName is who uses the computer, for the audit logs of the databases.
func userName() string {
	u, err := user.Current()
	if err != nil {
		return ""
	}
	name := u.Username
	if i := strings.LastIndexByte(name, '\\'); i >= 0 { // COMPUTER\name on Windows
		name = name[i+1:]
	}
	return strings.ReplaceAll(name, " ", ".")
}
