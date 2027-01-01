package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/mailsvb/openkca/internal/config"
	"github.com/mailsvb/openkca/internal/web"
)

// healthTimeout is below the --timeout of the image's HEALTHCHECK, so that
// Docker gets the reason of a failure.
const healthTimeout = 3 * time.Second

// healthcheck asks the server running with the configuration file whether
// it answers. The container image runs it as its HEALTHCHECK.
func healthcheck(args []string) error {
	path, err := configPath(flag.NewFlagSet("healthcheck", flag.ExitOnError), args)
	if err != nil {
		return err
	}
	url, err := healthURL(path)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), healthTimeout)
	defer cancel()
	if err := checkHealth(ctx, url); err != nil {
		return err
	}
	fmt.Println("ok")
	return nil
}

// healthURL returns the health check URL of the server with the
// configuration file at path, or of the first start's setup wizard while
// there is none or no administrator.
func healthURL(path string) (string, error) {
	listen, https := config.DefaultListen, true
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		cfg, err := config.Load(path)
		if err != nil {
			return "", err
		}
		listen, https = cfg.General.Listen, cfg.General.TLS() || noAccount(cfg)
	}
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "", fmt.Errorf("general.listen: %w", err)
	}
	// the port may be a service name, which a URL cannot have
	n, err := net.LookupPort("tcp", port)
	if err != nil {
		return "", fmt.Errorf("general.listen: %w", err)
	}
	if ip := net.ParseIP(host); host == "" || ip != nil && ip.IsUnspecified() {
		host = "127.0.0.1" // all interfaces
	}
	scheme := "http"
	if https {
		scheme = "https"
	}
	return scheme + "://" + net.JoinHostPort(host, strconv.Itoa(n)) + web.HealthPath, nil
}

// checkHealth requests url, which must answer 200 itself, not redirect.
func checkHealth(ctx context.Context, url string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	c := &http.Client{
		// No proxy. The certificate is self-issued or made for another
		// name, and nothing secret is sent or believed. The server may
		// take only key exchanges Go does not offer by default.
		Transport: &http.Transport{DisableKeepAlives: true,
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, CurvePreferences: config.KeyExchanges()}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	res, err := c.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %s", url, res.Status)
	}
	return nil
}
