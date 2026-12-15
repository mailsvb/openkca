package web

import (
	"io"
	"net/http"
)

// HealthPath answers health checks without a sign-in, on the server and on
// the setup wizard. It says only that the web server answers.
const HealthPath = "/healthz"

func healthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	io.WriteString(w, "ok\n")
}
