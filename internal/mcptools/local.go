package mcptools

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/retyc/retyc-paste/internal/crypto"
	"github.com/retyc/retyc-paste/pkg/client"
)

// LocalBackend implements Backend with pkg/client: encryption and decryption
// run locally, the server only sees ciphertext (zero-knowledge).
type LocalBackend struct {
	// Client is the only server get_paste talks to: share URLs pointing to
	// another host are rejected (a prompt-injected agent must not be able to
	// make this process fetch arbitrary URLs).
	Client *client.Client
}

var _ Backend = (*LocalBackend)(nil)

func rfc3339(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// Create implements Backend.
func (b *LocalBackend) Create(ctx context.Context, _ *mcp.CallToolRequest, in CreateInput) (*CreateOutput, error) {
	if in.Text == "" {
		return nil, errors.New("text must not be empty")
	}
	c, err := b.Client.Create(ctx, in.Text, client.CreateOptions{
		ExpiresIn:        in.ExpiresIn,
		BurnAfterReading: in.BurnAfterReading,
		Password:         in.Password,
		Title:            in.Title,
		Language:         in.Language,
	})
	if err != nil {
		return nil, err
	}
	return &CreateOutput{
		URL:           c.URL,
		ID:            c.ID,
		DeleteToken:   c.DeleteToken,
		ExpiresAt:     rfc3339(c.ExpiresAt),
		ZeroKnowledge: true,
	}, nil
}

// LinkSettings implements Backend: the expirations come from the server.
func (b *LocalBackend) LinkSettings(ctx context.Context, _ *mcp.CallToolRequest) (*LinkSettings, error) {
	cfg, err := b.Client.Config(ctx)
	if err != nil {
		return nil, err
	}
	exp := slices.Clone(cfg.Expirations)
	if cfg.AllowNever && !slices.Contains(exp, "never") {
		exp = append(exp, "never")
	}
	return &LinkSettings{BaseURL: b.Client.BaseURL(), Expirations: exp}, nil
}

// Get implements Backend.
func (b *LocalBackend) Get(ctx context.Context, _ *mcp.CallToolRequest, in GetInput) (*GetOutput, error) {
	su, err := client.ParseShareURL(in.URL)
	if err != nil {
		return nil, err
	}
	c := b.Client
	if !c.SameServer(su) {
		return nil, fmt.Errorf("%w: only %s is allowed", client.ErrForeignServer, c.BaseURL())
	}
	// The metadata never consumes the paste: a missing password is reported
	// before the read that would destroy a burn-after-reading paste.
	m, err := c.Meta(ctx, su.ID)
	if err != nil {
		return nil, err
	}
	if m.Password && in.Password == "" {
		return nil, fmt.Errorf("%w: call again with the password (the paste was not read)", client.ErrPasswordRequired)
	}
	if m.Version != 0 && !crypto.SupportedVersion(m.Version) {
		return nil, fmt.Errorf("client: unsupported paste version %d (the paste was not read)", m.Version)
	}
	p, err := c.Fetch(ctx, su.ID)
	if err != nil {
		return nil, err
	}
	content, err := p.DecryptContent(su.Key, in.Password)
	if err != nil {
		if p.BurnAfterReading {
			return nil, fmt.Errorf("%w (this burn-after-reading paste was destroyed by the read)", err)
		}
		return nil, err
	}
	return &GetOutput{
		ID:               p.ID,
		Text:             content.Text,
		Title:            content.Title,
		Language:         content.Language,
		BurnAfterReading: p.BurnAfterReading,
		CreatedAt:        rfc3339(&p.CreatedAt),
		ExpiresAt:        rfc3339(p.ExpiresAt),
	}, nil
}
