package main

import (
	"bytes"
	"log/slog"
	"net/url"
	"strings"
	"testing"

	"github.com/retyc/retyc-paste/internal/config"
)

func TestWarnConfig(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	cfg := config.Default()
	cfg.Storage = "s3"
	cfg.S3.Insecure = true
	warnConfig(cfg, log)
	if out := buf.String(); !strings.Contains(out, "PUBLIC_URL") || !strings.Contains(out, "S3_INSECURE") {
		t.Fatalf("missing warnings: %s", out)
	}

	buf.Reset()
	cfg = config.Default()
	cfg.PublicURL, _ = url.Parse("https://paste.example.com")
	warnConfig(cfg, log)
	if buf.Len() != 0 {
		t.Fatalf("unexpected warnings: %s", buf.String())
	}
}
