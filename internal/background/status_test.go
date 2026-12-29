package background

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/vault"
)

// TestJobStatus: a job that fails or panics is recorded for its database
// and goes on; a success ends the failure.
func TestJobStatus(t *testing.T) {
	d := &Database{Name: "one"}
	ctx := context.Background()
	run := func(name string, do func() (bool, error)) {
		d.runJob(ctx, name, func(context.Context, *vault.Keyring, bool) (bool, error) { return do() }, nil, true)
	}
	run(jobSign, func() (bool, error) { panic("odd certificate") })
	first := d.Status()
	if !strings.Contains(first.Err, "odd certificate") || first.LastRun.IsZero() || first.Since.IsZero() {
		t.Fatalf("after a panic: %+v", first)
	}
	time.Sleep(2 * time.Millisecond)
	run(jobSign, func() (bool, error) { return true, errors.New("no CRL") })
	run(jobOCSP, func() (bool, error) { return true, nil })
	if s := d.Status(); s.Err != "no CRL" || !s.Since.Equal(first.Since) || !s.LastRun.After(first.LastRun) {
		t.Fatalf("after another failure: %+v", s)
	}
	run(jobSign, func() (bool, error) { return false, nil }) // had nothing to look at
	if s := d.Status(); s.Err != "no CRL" {
		t.Fatalf("a run without work ended the failure: %+v", s)
	}
	run(jobSign, func() (bool, error) { return true, nil })
	if s := d.Status(); s.Err != "" {
		t.Fatalf("after a success: %+v", s)
	}
}
