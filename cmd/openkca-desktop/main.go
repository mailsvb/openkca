//go:build windows || darwin

// Command openkca-desktop is the desktop app for Windows and macOS: a
// window with the same pages as the server (command openkca), without a
// login. It keeps its databases and its log in a folder of its own
// (desktop.Folder). Nothing goes on once its window is closed.
//
// It needs the web view of the system: WebKit, which is part of macOS, or
// WebView2, which Windows 11 has and Windows 10 may have to install.
package main

import (
	"crypto/sha256"
	"fmt"
	"path/filepath"
	"runtime"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"

	"github.com/mailsvb/openkca/internal/desktop"
)

// version is set at build time: -ldflags "-X main.version=0.10.0".
var version = "dev"

// The systems want their windows on the main thread.
func init() { runtime.LockOSThread() }

func main() {
	folder, err := desktop.Folder()
	var w *window
	if err == nil {
		w, err = open(desktop.Options{Folder: folder})
	} else {
		w = newWindow("")
	}
	if err != nil {
		w.fail("OpenKCA cannot start", err)
	}
	w.app.Run()
}

// window is the app and its one window.
type window struct {
	app *application.App
	win *application.WebviewWindow
	kca *desktop.App
}

func newWindow(folder string) *window {
	w := &window{}
	id := sha256.Sum256([]byte(folder))
	w.app = application.New(application.Options{
		Name:        "OpenKCA",
		Description: "Version " + version + ". Your own certificate authority.",
		// A second start with the same folder shows the window of the first.
		SingleInstance: &application.SingleInstanceOptions{UniqueID: fmt.Sprintf("com.github.mailsvb.openkca.%x", id[:8]),
			OnSecondInstanceLaunch: func(application.SecondInstanceData) { w.show() }},
		Mac:     application.MacOptions{ApplicationShouldTerminateAfterLastWindowClosed: true},
		Windows: application.WindowsOptions{WebviewUserDataPath: filepath.Join(folder, "webview")},
		OnShutdown: func() {
			if w.kca != nil {
				w.kca.Close()
			}
		},
	})
	if m := menu(); m != nil {
		w.app.Menu.SetApplicationMenu(m)
	}
	return w
}

// open starts OpenKCA and makes its window. What o leaves out is done with
// the system's dialogs (tests have none).
func open(o desktop.Options) (*window, error) {
	w := newWindow(o.Folder)
	o.Version = version
	if o.Save == nil {
		o.Save = w.askWhere
	}
	if o.Print == nil {
		o.Print = w.print
	}
	if o.Failed == nil {
		o.Failed = func(err error) { w.message("The file could not be saved", err.Error()) }
	}
	kca, err := desktop.Start(o)
	if err != nil {
		return w, err
	}
	w.kca = kca
	w.win = w.app.Window.NewWithOptions(application.WebviewWindowOptions{
		Title: "OpenKCA", Width: 1280, Height: 860, MinWidth: 480, MinHeight: 480,
		URL: kca.URL, ZoomControlEnabled: true,
	})
	return w, nil
}

// askWhere asks where to save a file called name.
func (w *window) askWhere(name string) (string, error) {
	d := w.app.Dialog.SaveFile()
	d.SetFilename(name)
	d.CanCreateDirectories(true)
	d.AllowsOtherFileTypes(true)
	d.AttachToWindow(w.win)
	return d.PromptForSingleSelection()
}

func (w *window) print() {
	if err := w.win.Print(); err != nil {
		w.kca.Log().Error("printing failed", "err", err)
	}
}

func (w *window) show() {
	if w.win != nil {
		w.win.Restore()
		w.win.Focus()
	}
}

func (w *window) message(title, text string) {
	d := w.app.Dialog.Error()
	d.SetTitle(title)
	d.SetMessage(text)
	if w.win != nil {
		d.AttachToWindow(w.win)
	}
	d.Show()
}

// fail shows why the app cannot start and ends it.
func (w *window) fail(title string, err error) {
	w.app.Event.OnApplicationEvent(events.Common.ApplicationStarted, func(*application.ApplicationEvent) {
		d := w.app.Dialog.Error()
		d.SetTitle(title)
		d.SetMessage(err.Error())
		d.AddButton("OK").OnClick(w.app.Quit)
		d.Show()
	})
}

// menu is the menu bar of macOS, where the keys for copying, pasting and
// closing come from. Windows needs none.
func menu() *application.Menu {
	if runtime.GOOS != "darwin" {
		return nil
	}
	m := application.NewMenu()
	m.AddRole(application.AppMenu)
	m.AddRole(application.FileMenu)
	m.AddRole(application.EditMenu)
	view := m.AddSubmenu("View")
	view.AddRole(application.Reload)
	view.AddSeparator()
	view.AddRole(application.ResetZoom)
	view.AddRole(application.ZoomIn)
	view.AddRole(application.ZoomOut)
	view.AddSeparator()
	view.AddRole(application.ToggleFullscreen)
	m.AddRole(application.WindowMenu)
	return m
}
