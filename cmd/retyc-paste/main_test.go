package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/retyc/retyc-paste/internal/config"
	"github.com/retyc/retyc-paste/internal/paste"
	"github.com/retyc/retyc-paste/internal/server"
	"github.com/retyc/retyc-paste/internal/store/local"
)

func TestRunBasics(t *testing.T) {
	ctx := context.Background()
	var out, errb bytes.Buffer
	if err := run(ctx, []string{"version"}, nil, &out, &errb); err != nil || !strings.HasPrefix(out.String(), "retyc-paste dev") {
		t.Fatalf("version: %q %v", out.String(), err)
	}
	if err := run(ctx, nil, nil, &out, &errb); !errors.Is(err, errUsage) {
		t.Fatalf("no args: %v", err)
	}
	if err := run(ctx, []string{"bogus"}, nil, &out, &errb); !errors.Is(err, errUsage) {
		t.Fatalf("unknown: %v", err)
	}
	if err := run(ctx, []string{"serve", "-h"}, nil, &out, &errb); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("serve -h: %v", err)
	}
	if !strings.Contains(errb.String(), "RETYC_PASTE_LISTEN") {
		t.Fatalf("serve usage lacks env names: %s", errb.String())
	}
	errb.Reset()
	if err := run(ctx, []string{"serve", "--storage", "ftp"}, nil, &out, &errb); err == nil || !strings.Contains(err.Error(), "storage") {
		t.Fatalf("invalid config: %v", err)
	}
}

func TestCreateGetPurge(t *testing.T) {
	t.Setenv(envPassword, "")
	dir := t.TempDir()
	st, err := local.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.RateCreate = config.Rate{} // tests create pastes in a row
	srv, err := server.New(paste.NewService(st, cfg, nil), server.Options{Version: "t"})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	ctx := context.Background()

	var out, errb bytes.Buffer
	if err := run(ctx, []string{"create", "--server", ts.URL, "--expires", "1h", "--burn"}, strings.NewReader("from stdin\n"), &out, &errb); err != nil {
		t.Fatalf("create: %v (%s)", err, errb.String())
	}
	url := strings.TrimSpace(out.String())
	if !strings.HasPrefix(url, ts.URL+"/p/") || !strings.Contains(errb.String(), "delete token:") {
		t.Fatalf("create output: %q %q", url, errb.String())
	}
	out.Reset()
	if err := run(ctx, []string{"get", "--server", ts.URL, url}, nil, &out, &errb); err != nil || out.String() != "from stdin\n" {
		t.Fatalf("get: %q %v", out.String(), err)
	}
	if err := run(ctx, []string{"get", "--server", ts.URL, url}, nil, &out, &errb); err == nil {
		t.Fatal("burned paste read twice")
	}

	t.Setenv(envPassword, "pw")
	out.Reset()
	if err := run(ctx, []string{"create", "--server", ts.URL, "--password"}, strings.NewReader("secret"), &out, &errb); err != nil {
		t.Fatal(err)
	}
	url = strings.TrimSpace(out.String())
	out.Reset()
	if err := run(ctx, []string{"get", "--server", ts.URL, url}, nil, &out, &errb); err != nil || out.String() != "secret" {
		t.Fatalf("get with password: %q %v", out.String(), err)
	}

	// Without a password (and no terminal to ask), a burn-after-reading
	// paste is refused before the read that would destroy it.
	out.Reset()
	if err := run(ctx, []string{"create", "--server", ts.URL, "--password", "--burn"}, strings.NewReader("once"), &out, &errb); err != nil {
		t.Fatal(err)
	}
	url = strings.TrimSpace(out.String())
	t.Setenv(envPassword, "")
	defer func(p string) { ttyPath = p }(ttyPath)
	ttyPath = filepath.Join(dir, "no-tty")
	if err := run(ctx, []string{"get", "--server", ts.URL, url}, nil, &out, &errb); err == nil {
		t.Fatal("get without a password succeeded")
	}
	t.Setenv(envPassword, "pw")
	out.Reset()
	if err := run(ctx, []string{"get", "--server", ts.URL, url}, nil, &out, &errb); err != nil || out.String() != "once" {
		t.Fatalf("get after a refused read: %q %v", out.String(), err)
	}

	out.Reset()
	if err := run(ctx, []string{"purge", "--data-dir", dir}, nil, &out, &errb); err != nil || !strings.Contains(out.String(), "purged 0") {
		t.Fatalf("purge: %q %v", out.String(), err)
	}
}
