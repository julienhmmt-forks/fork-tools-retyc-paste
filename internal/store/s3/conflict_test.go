package s3

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"

	"github.com/retyc/retyc-paste/internal/store"
	"github.com/retyc/retyc-paste/internal/store/storetest"
)

// fakeS3 answers every request with a canned response, without a server.
type fakeS3 func(r *http.Request) *http.Response

func (f fakeS3) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Body != nil {
		_, _ = io.Copy(io.Discard, r.Body)
		_ = r.Body.Close()
	}
	resp := f(r)
	resp.Request = r
	return resp, nil
}

func xmlError(status int, code string) *http.Response {
	body := `<?xml version="1.0" encoding="UTF-8"?><Error><Code>` + code + `</Code><Message>x</Message></Error>`
	return &http.Response{
		StatusCode:    status,
		Status:        strconv.Itoa(status) + " " + http.StatusText(status),
		Header:        http.Header{"Content-Type": {"application/xml"}},
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
	}
}

func newFakeStore(t *testing.T, f fakeS3) *Store {
	t.Helper()
	s, err := newStore(Config{Endpoint: "http://127.0.0.1:9", Region: "us-east-1", Bucket: "bucket", AccessKey: "k", SecretKey: "s", UsePathStyle: true},
		func(http.RoundTripper) http.RoundTripper { return f }, 1)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestIsPrecondition(t *testing.T) {
	for code, want := range map[string]bool{
		minio.PreconditionFailed: true,
		errConditionalConflict:   true,
		minio.NoSuchKey:          false,
		"InternalError":          false,
	} {
		if got := isPrecondition(minio.ErrorResponse{Code: code}); got != want {
			t.Errorf("isPrecondition(%s) = %v, want %v", code, got, want)
		}
	}
}

// AWS answers 409 ConditionalRequestConflict when two conditional writes on
// the same key race: it must map to ErrExists, not to an internal error.
func TestCreateConflictIsExists(t *testing.T) {
	s := newFakeStore(t, func(*http.Request) *http.Response {
		return xmlError(http.StatusConflict, errConditionalConflict)
	})
	p := &store.Paste{ID: storetest.RandomID(), Version: 1}
	if err := s.Create(t.Context(), p); !errors.Is(err, store.ErrExists) {
		t.Fatalf("create: %v, want ErrExists", err)
	}
}

// A 409 on the claim means another reader is claiming the paste concurrently.
func TestTakeClaimConflictIsNotFound(t *testing.T) {
	p := &store.Paste{ID: storetest.RandomID(), Version: 1, BurnAfterRead: true}
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	s := newFakeStore(t, func(r *http.Request) *http.Response {
		if r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/claims/") {
			return xmlError(http.StatusConflict, errConditionalConflict)
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			return xmlError(http.StatusInternalServerError, "InternalError")
		}
		body := data
		if r.Method == http.MethodHead {
			body = nil
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Status:     "200 OK",
			Header: http.Header{
				"Content-Type":   {"application/json"},
				"Content-Length": {strconv.Itoa(len(data))},
				"Etag":           {`"abc"`},
				"Last-Modified":  {time.Now().UTC().Format(http.TimeFormat)},
			},
			Body:          io.NopCloser(bytes.NewReader(body)),
			ContentLength: int64(len(body)),
		}
	})
	if _, err := s.Take(t.Context(), p.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("take: %v, want ErrNotFound", err)
	}
}
