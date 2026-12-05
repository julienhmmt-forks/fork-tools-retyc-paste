// Package mcptools defines the retyc-paste MCP tools (docs/SPEC.md §7), shared
// by the hosted streamable HTTP endpoint and the local stdio server.
package mcptools

import (
	"context"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// CreateInput are the create_paste arguments.
type CreateInput struct {
	Text             string `json:"text" jsonschema:"The exact text to share (UTF-8): code, logs, notes, a document, a configuration file... Must fit the server size limit (128 KiB by default)."`
	ExpiresIn        string `json:"expires_in,omitempty" jsonschema:"How long the link works. Omit to use the server default (usually 1d = one day)."`
	BurnAfterReading bool   `json:"burn_after_reading,omitempty" jsonschema:"If true, the paste is deleted the first time someone opens the link, so it can be read only once. Use it for secrets (passwords, API keys). Default false."`
	Password         string `json:"password,omitempty" jsonschema:"Optional extra password needed to open the link. Only set it if the user asks for one, and remind them to share it separately."`
}

// CreateOutput is the create_paste result.
type CreateOutput struct {
	URL           string `json:"url" jsonschema:"Share URL to give to the user as is. The decryption key is in the #fragment: anyone with the full URL (and the password, if any) can read the paste."`
	ID            string `json:"id"`
	DeleteToken   string `json:"delete_token" jsonschema:"Secret token that allows deleting the paste (DELETE /api/v1/pastes/{id} with header X-Delete-Token)."`
	ExpiresAt     string `json:"expires_at,omitempty" jsonschema:"RFC 3339 expiry time; empty if the paste never expires."`
	ZeroKnowledge bool   `json:"zero_knowledge" jsonschema:"True if the text was encrypted before reaching the server."`
}

// GetInput are the get_paste arguments.
type GetInput struct {
	URL      string `json:"url" jsonschema:"Full share URL including the part after #, e.g. https://paste.retyc.com/p/AbC123xYz789#key"`
	Password string `json:"password,omitempty" jsonschema:"Password, if the paste is password-protected."`
}

// GetOutput is the get_paste result. The text is returned once, as the
// tool's text content; the structured output only carries the metadata, so a
// large paste is not serialized twice in the same response.
type GetOutput struct {
	ID               string `json:"id"`
	Text             string `json:"-"`
	BurnAfterReading bool   `json:"burn_after_reading" jsonschema:"True if the paste was destroyed by this read."`
	CreatedAt        string `json:"created_at"`
	ExpiresAt        string `json:"expires_at,omitempty"`
}

// Backend performs the paste operations.
type Backend interface {
	Create(ctx context.Context, req *mcp.CallToolRequest, in CreateInput) (*CreateOutput, error)
	Get(ctx context.Context, req *mcp.CallToolRequest, in GetInput) (*GetOutput, error)
}

// Options configures the MCP server.
type Options struct {
	Version string
	// Hosted is true for the server-side /mcp endpoint: the text and the key
	// reach the server, and tool descriptions say so.
	Hosted bool
	// Expirations and DefaultExpiration, when known, list the exact
	// expires_in values in the tool description.
	Expirations       []string
	DefaultExpiration string
}

// expiryHelp describes the accepted expires_in values.
func expiryHelp(opts Options) string {
	if len(opts.Expirations) == 0 {
		return "expires_in: 5m, 1h, 1d, 1w or 1mo (m = minutes, h = hours, d = days, w = weeks, mo = months); " +
			"omit it for the server default."
	}
	help := "expires_in: one of " + strings.Join(opts.Expirations, ", ") +
		" (m = minutes, h = hours, d = days, w = weeks, mo = months)"
	if opts.DefaultExpiration != "" {
		help += "; default " + opts.DefaultExpiration
	}
	return help + "."
}

// NewServer returns an MCP server exposing create_paste and get_paste.
func NewServer(b Backend, opts Options) *mcp.Server {
	privacy := "Encrypted locally before upload (zero-knowledge): the server never sees the text or the key."
	if opts.Hosted {
		privacy = "Stored encrypted; this server sees the text briefly while encrypting or decrypting it."
	}
	instructions := "retyc-paste turns text into a short-lived, encrypted share link. " +
		"When the user wants to share or send text, code, logs or a document as a link, or the content is too long " +
		"for a chat message, call create_paste and give the user the returned URL exactly as is (keep the part after #: " +
		"it is the decryption key). When the user gives a retyc-paste link (/p/...#...), call get_paste to read it. " +
		privacy

	s := mcp.NewServer(&mcp.Implementation{Name: "retyc-paste", Title: "Retyc Paste", Version: opts.Version},
		&mcp.ServerOptions{Instructions: instructions})

	mcp.AddTool(s, &mcp.Tool{
		Name:  "create_paste",
		Title: "Share text as a link",
		Description: "Upload text and get back a share link (URL) to give to the user. Use it when the user wants to share, " +
			"send or publish text, code, logs, notes or a document as a link, or when the content is too long for a chat message. " +
			"Give the user the full URL exactly as returned, including the part after #. " +
			expiryHelp(opts) + " burn_after_reading: the link works only once, the paste is deleted when first opened. " +
			privacy,
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    false,
			DestructiveHint: ptr(false),
			IdempotentHint:  false,
			OpenWorldHint:   ptr(true),
		},
	}, func(ctx context.Context, req *mcp.CallToolRequest, in CreateInput) (*mcp.CallToolResult, CreateOutput, error) {
		out, err := b.Create(ctx, req, in)
		if err != nil {
			return nil, CreateOutput{}, err
		}
		var sb strings.Builder
		sb.WriteString(out.URL)
		sb.WriteString("\nShare this full link (including the part after #).")
		if out.ExpiresAt != "" {
			fmt.Fprintf(&sb, " Expires %s.", out.ExpiresAt)
		} else {
			sb.WriteString(" Never expires.")
		}
		if in.BurnAfterReading {
			sb.WriteString(" Can be opened only once.")
		}
		if in.Password != "" {
			sb.WriteString(" Password protected: share the password separately.")
		}
		fmt.Fprintf(&sb, "\nDelete token (private, only to delete it early): %s", out.DeleteToken)
		return textResult(sb.String()), *out, nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:  "get_paste",
		Title: "Read a shared paste",
		Description: "Read the text behind a retyc-paste share link. Use it when the user gives a link like " +
			"https://<host>/p/<id>#<key> and wants its content. Pass the full URL including the part after #. " +
			"Warning: a burn-after-reading paste is deleted by this read, so read it only when the user asks to. " +
			privacy,
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint: false,
			// Reading a burn-after-reading paste deletes it.
			DestructiveHint: ptr(true),
			IdempotentHint:  false,
			OpenWorldHint:   ptr(true),
		},
	}, func(ctx context.Context, req *mcp.CallToolRequest, in GetInput) (*mcp.CallToolResult, GetOutput, error) {
		out, err := b.Get(ctx, req, in)
		if err != nil {
			return nil, GetOutput{}, err
		}
		return textResult(out.Text), *out, nil
	})
	return s
}

func textResult(s string) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: s}}}
}

func ptr[T any](v T) *T { return &v }
