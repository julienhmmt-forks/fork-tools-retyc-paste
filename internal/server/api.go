package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
	"mime"
	"net/http"

	"github.com/retyc/retyc-paste/internal/crypto"
	"github.com/retyc/retyc-paste/internal/paste"
	"github.com/retyc/retyc-paste/internal/store"
)

// bodyOverhead is the JSON envelope allowance on top of the payload.
const bodyOverhead = 64 << 10

// jsonEscapeFactor is the worst-case JSON inflation of a text byte: a control
// character is escaped as \u00XX (6 bytes). Base64 ciphertext (4/3) is below.
const jsonEscapeFactor = 6

// maxBodyBytes bounds a JSON request carrying up to max_size bytes of text
// or ciphertext. max_size itself is enforced on the decoded value.
func maxBodyBytes(maxSize int64) int64 {
	if maxSize > (math.MaxInt64-bodyOverhead)/jsonEscapeFactor {
		return math.MaxInt64
	}
	return jsonEscapeFactor*maxSize + bodyOverhead
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(v); err != nil {
		http.Error(w, `{"error":{"code":"internal","message":"encoding failed"}}`, http.StatusInternalServerError)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Del("Content-Length")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, apiError{Error: errorBody{Code: code, Message: msg}})
}

func methodNotAllowed(allow string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Allow", allow)
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
	})
}

func (s *Server) handleConfig(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, configResponse{
		Version:               s.version,
		MaxSize:               s.cfg.MaxSize,
		Expirations:           s.cfg.ExpirationLabels(),
		DefaultExpiration:     s.cfg.DefaultExpiration,
		AllowNever:            s.cfg.AllowNever,
		AllowServerEncryption: s.cfg.AllowServerEncryption,
		MCPEnabled:            s.cfg.MCPEnabled,
	})
}

type createRequest struct {
	// Client-encrypted mode.
	Version    *int    `json:"version"`
	Ciphertext *string `json:"ciphertext"`
	IV         string  `json:"iv"`
	Salt       string  `json:"salt"`
	// Plaintext mode.
	Text     *string `json:"text"`
	Title    string  `json:"title"`
	Language string  `json:"language"`
	// Bool in encrypted mode, string in plaintext mode.
	Password         json.RawMessage `json:"password"`
	BurnAfterReading bool            `json:"burn_after_reading"`
	ExpiresIn        string          `json:"expires_in"`
}

func badRequest(w http.ResponseWriter, code, msg string) {
	writeError(w, http.StatusBadRequest, code, msg)
}

// requestMediaType returns the lower-cased media type of the request body.
func requestMediaType(r *http.Request) string {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		return ""
	}
	return mt
}

// decodeB64 decodes a base64url (no padding) field.
func decodeB64(s string) ([]byte, bool) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	return b, err == nil
}

func (s *Server) handleCreate(w http.ResponseWriter, r *http.Request) {
	if lim, retry := s.takeCreate(s.clientAddr(r)); lim != nil {
		s.tooMany(w, lim, retry)
		return
	}
	switch requestMediaType(r) {
	case "application/json":
	case "text/plain", "":
		s.handleCreateRaw(w, r)
		return
	case "application/x-www-form-urlencoded":
		// curl's default for --data-binary: the body is still taken verbatim
		// as raw text, never form-decoded.
		s.handleCreateRaw(w, r)
		return
	default:
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json or text/plain")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes(s.cfg.MaxSize))
	var req createRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			writeError(w, http.StatusRequestEntityTooLarge, "too_large", "request body too large")
			return
		}
		badRequest(w, "invalid_json", "invalid JSON body: "+err.Error())
		return
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		badRequest(w, "invalid_json", "unexpected data after the JSON object")
		return
	}

	var (
		created *paste.Created
		err     error
	)
	switch {
	case req.Text != nil && req.Ciphertext != nil:
		badRequest(w, "invalid_request", "send either text or ciphertext, not both")
		return
	case req.Text != nil:
		if req.IV != "" || req.Salt != "" || req.Version != nil {
			badRequest(w, "invalid_request", "version, iv and salt are not allowed with text")
			return
		}
		var password string
		if len(req.Password) > 0 && string(req.Password) != "null" {
			if err := json.Unmarshal(req.Password, &password); err != nil {
				badRequest(w, "invalid_password", "password must be a string in plaintext mode")
				return
			}
		}
		created, err = s.createPlain(r.Context(), paste.PlainInput{
			Text:             *req.Text,
			Title:            req.Title,
			Language:         req.Language,
			Password:         password,
			BurnAfterReading: req.BurnAfterReading,
			ExpiresIn:        req.ExpiresIn,
		})
	case req.Ciphertext != nil:
		if req.Title != "" || req.Language != "" {
			// Sent in clear, they would reach the server: they belong in the ciphertext (format v2).
			badRequest(w, "invalid_request", "title and language are not allowed with ciphertext: encrypt them (format v2)")
			return
		}
		version := crypto.Version
		if req.Version != nil {
			if version = *req.Version; !crypto.SupportedVersion(version) {
				badRequest(w, "invalid_version", "version must be 1 or 2")
				return
			}
		}
		var hasPassword bool
		if len(req.Password) > 0 && string(req.Password) != "null" {
			if err := json.Unmarshal(req.Password, &hasPassword); err != nil {
				badRequest(w, "invalid_password", "password must be a boolean in encrypted mode")
				return
			}
		}
		if int64(base64.RawURLEncoding.DecodedLen(len(*req.Ciphertext))) > s.cfg.MaxSize {
			writeError(w, http.StatusRequestEntityTooLarge, "too_large", "ciphertext exceeds the maximum size")
			return
		}
		ct, ok1 := decodeB64(*req.Ciphertext)
		iv, ok2 := decodeB64(req.IV)
		salt, ok3 := decodeB64(req.Salt)
		if !ok1 || !ok2 || !ok3 {
			badRequest(w, "invalid_encoding", "ciphertext, iv and salt must be base64url without padding")
			return
		}
		created, err = s.svc.CreateEncrypted(r.Context(), paste.EncryptedInput{
			Version:          version,
			Ciphertext:       ct,
			IV:               iv,
			Salt:             salt,
			Password:         hasPassword,
			BurnAfterReading: req.BurnAfterReading,
			ExpiresIn:        req.ExpiresIn,
		})
	default:
		badRequest(w, "invalid_request", "either text or ciphertext is required")
		return
	}
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	pageURL := s.baseURL(r) + "/p/" + created.ID
	w.Header().Set("Location", pageURL)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, s.createdResponse(r, created))
}

// createdResponse builds the 201 body; the share URL carries #<key> only
// when the server encrypted the paste.
func (s *Server) createdResponse(r *http.Request, created *paste.Created) createResponse {
	resp := createResponse{
		ID:              created.ID,
		URL:             s.baseURL(r) + "/p/" + created.ID,
		DeleteToken:     created.DeleteToken,
		ExpiresAt:       created.ExpiresAt,
		ServerEncrypted: created.Key != nil,
	}
	if created.Key != nil {
		resp.URL += "#" + crypto.EncodeKey(created.Key)
	}
	return resp
}

func toResponse(p *store.Paste) pasteResponse {
	enc := base64.RawURLEncoding
	return pasteResponse{
		ID:               p.ID,
		Version:          p.Version,
		Ciphertext:       enc.EncodeToString(p.Ciphertext),
		IV:               enc.EncodeToString(p.IV),
		Salt:             enc.EncodeToString(p.Salt),
		Password:         p.Password,
		BurnAfterReading: p.BurnAfterRead,
		CreatedAt:        p.CreatedAt,
		ExpiresAt:        p.ExpiresAt,
	}
}

func (s *Server) handleGet(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.allow(w, s.readLim, s.clientAddr(r)) {
		return
	}
	p, err := s.svc.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toResponse(p))
}

func (s *Server) handleMeta(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.allow(w, s.readLim, s.clientAddr(r)) {
		return
	}
	p, err := s.svc.Peek(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, pasteMetaResponse{
		ID:               p.ID,
		Version:          p.Version,
		Password:         p.Password,
		BurnAfterReading: p.BurnAfterRead,
		CreatedAt:        p.CreatedAt,
		ExpiresAt:        p.ExpiresAt,
	})
}

func (s *Server) handleDelete(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	// Writes share the create bucket (documented in the route description).
	if !s.allow(w, s.createLim, s.clientAddr(r)) {
		return
	}
	if err := s.svc.Delete(r.Context(), r.PathValue("id"), r.Header.Get("X-Delete-Token")); err != nil {
		s.writeErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
