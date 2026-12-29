package web

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

// TestMenuPanels: the panel of every menu is a dialog with a name, a close
// button and one body that scrolls, so that app.js can open it as an
// overlay on small screens.
func TestMenuPanels(t *testing.T) {
	files, err := fs.Glob(templateFS, "templates/*.html")
	if err != nil {
		t.Fatal(err)
	}
	tag := regexp.MustCompile(`<(\w+) class="menu-panel[^\n]*`)
	n := 0
	for _, f := range files {
		b, _ := fs.ReadFile(templateFS, f)
		src := string(b)
		for _, m := range tag.FindAllStringSubmatchIndex(src, -1) {
			n++
			line := src[m[0]:m[1]]
			if src[m[2]:m[3]] != "dialog" || !strings.Contains(line, "aria-label=") {
				t.Errorf("%s: a menu's panel is no named dialog: %s", f, line)
			}
			rest := src[m[0]:]
			head := strings.Contains(line, `{{template "menuhead"`)
			if !head { // a head of its own, up to the body
				own, _, ok := strings.Cut(rest, `<div class="menu-body">`)
				head = ok && strings.Contains(own, `{{template "menuclose"}}`)
			}
			if !head {
				t.Errorf("%s: a menu's panel has no close button: %s", f, line)
			}
		}
		if strings.Count(src, `class="menu-panel`) != len(tag.FindAllString(src, -1)) {
			t.Errorf("%s: a menu's panel is written in another way", f)
		}
	}
	if n < 10 {
		t.Errorf("only %d menus found", n)
	}
}

// TestSmallScreens: the style sheet and the script draw the line between
// small and larger screens at the same size.
func TestSmallScreens(t *testing.T) {
	css, err := fs.ReadFile(staticFS, "static/style.css")
	if err != nil {
		t.Fatal(err)
	}
	js, err := fs.ReadFile(staticFS, "static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	const small = "(max-width: 900px), (max-height: 540px)"
	if !strings.Contains(string(css), "@media "+small+" {") || !strings.Contains(string(css), "@media (min-width: 901px) and (min-height: 541px) {") {
		t.Error("style.css: small screens are defined otherwise")
	}
	if !strings.Contains(string(js), `matchMedia("`+small+`")`) {
		t.Error("app.js: small screens are defined otherwise")
	}
}
