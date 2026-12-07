package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/term"

	"github.com/retyc/retyc-paste/internal/crypto"
	"github.com/retyc/retyc-paste/internal/mcptools"
	"github.com/retyc/retyc-paste/pkg/client"
)

const (
	envServer   = "RETYC_PASTE_SERVER"
	envPassword = "RETYC_PASTE_PASSWORD" //nolint:gosec // env var name, not a credential
	// maxInput caps what create reads; the server enforces its own max_size.
	maxInput = 64 << 20
)

func defaultServer() string {
	if s := os.Getenv(envServer); s != "" {
		return s
	}
	return "http://localhost:8080"
}

func newClient(server string) (*client.Client, error) {
	return client.New(server, client.WithUserAgent(userAgent()))
}

// promptPassword reads a password from the controlling terminal without echo.
func promptPassword(prompt string, stderr io.Writer) (string, error) {
	tty, err := os.OpenFile(ttyPath, os.O_RDWR, 0)
	if err != nil {
		return "", fmt.Errorf("no terminal to prompt for a password; set %s", envPassword)
	}
	defer tty.Close()
	fmt.Fprint(stderr, prompt)
	pw, err := term.ReadPassword(int(tty.Fd()))
	fmt.Fprintln(stderr)
	if err != nil {
		return "", fmt.Errorf("read password: %w", err)
	}
	return string(pw), nil
}

func cmdCreate(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := newFlagSet("create", "create [flags] [file]\n\nEncrypts the input locally (zero-knowledge) and prints the share URL.\n"+
		"Reads stdin when no file is given. The delete token is printed on stderr.", stderr)
	server := fs.String("server", defaultServer(), "server URL (env "+envServer+")")
	expires := fs.String("expires", "", "expiration, e.g. 5m, 1h, 1d, 1w, 1mo, never (default: server default)")
	burn := fs.Bool("burn", false, "burn after reading: delete the paste after its first read")
	password := fs.Bool("password", false, "protect with a password (from env "+envPassword+", or prompted)")
	title := fs.String("title", "", "optional title or file name shown above the text, e.g. main.go (encrypted)")
	language := fs.String("language", "", "optional syntax for highlighting, e.g. go, python, diff, markdown, plaintext (encrypted;\n"+
		"default: guessed by the viewer from the title's extension or the text)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if err := (crypto.Content{Title: *title, Language: *language}).Validate(); err != nil {
		return fmt.Errorf("%w: %w", errUsage, err)
	}
	if fs.NArg() > 1 {
		fs.Usage()
		return fmt.Errorf("%w: at most one file", errUsage)
	}
	in := stdin
	if fs.NArg() == 1 && fs.Arg(0) != "-" {
		f, err := os.Open(fs.Arg(0))
		if err != nil {
			return err
		}
		defer f.Close()
		in = f
	}
	data, err := io.ReadAll(io.LimitReader(in, maxInput+1))
	if err != nil {
		return fmt.Errorf("read input: %w", err)
	}
	if len(data) > maxInput {
		return fmt.Errorf("input larger than %d bytes", maxInput)
	}
	if len(data) == 0 {
		return errors.New("empty input")
	}
	var pw string
	if *password {
		if pw = os.Getenv(envPassword); pw == "" {
			if pw, err = promptPassword("Password: ", stderr); err != nil {
				return err
			}
			confirm, err := promptPassword("Confirm password: ", stderr)
			if err != nil {
				return err
			}
			if confirm != pw {
				return errors.New("passwords do not match")
			}
		}
		if pw == "" {
			return errors.New("empty password")
		}
	}
	c, err := newClient(*server)
	if err != nil {
		return err
	}
	created, err := c.Create(ctx, string(data), client.CreateOptions{
		ExpiresIn: *expires, BurnAfterReading: *burn, Password: pw, Title: *title, Language: *language,
	})
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, created.URL)
	fmt.Fprintf(stderr, "delete token: %s\n", created.DeleteToken)
	return nil
}

func cmdGet(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("get", "get [flags] <share-url>\n\nDownloads and decrypts a paste locally, prints the text on stdout.\n"+
		"Only share URLs of --server are accepted (see --allow-any-host).\n"+
		"On a terminal, control characters are neutralised (see --raw).\n"+
		"Warning: burn-after-reading pastes are destroyed by this read.", stderr)
	server := fs.String("server", defaultServer(), "server URL (env "+envServer+")")
	anyHost := fs.Bool("allow-any-host", false, "accept share URLs pointing to a server other than --server")
	raw := fs.Bool("raw", false, "write the text as is, even on a terminal")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return fmt.Errorf("%w: a share URL is required", errUsage)
	}
	su, err := client.ParseShareURL(fs.Arg(0))
	if err != nil {
		return err
	}
	c, err := newClient(strings.TrimSpace(*server))
	if err != nil {
		return err
	}
	if !c.SameServer(su) {
		if !*anyHost {
			return fmt.Errorf("%w: %s is not %s (use --server, or --allow-any-host to trust it)",
				client.ErrForeignServer, su.Server, c.BaseURL())
		}
		if c, err = newClient(su.Server); err != nil {
			return err
		}
	}
	// Get the password before the read: the metadata never consumes the
	// paste, so a burn-after-reading paste is not destroyed when there is no
	// way to ask for its password.
	meta, err := c.Meta(ctx, su.ID)
	if err != nil {
		return err
	}
	if meta.Version != 0 && !crypto.SupportedVersion(meta.Version) {
		return fmt.Errorf("client: unsupported paste version %d (the paste was not read)", meta.Version)
	}
	pw := ""
	if meta.Password {
		if pw = os.Getenv(envPassword); pw == "" {
			if pw, err = promptPassword("Password: ", stderr); err != nil {
				return err
			}
		}
	}
	p, err := c.Fetch(ctx, su.ID)
	if err != nil {
		return err
	}
	for attempt := 0; ; attempt++ {
		if p.Password && pw == "" {
			if pw, err = promptPassword("Password: ", stderr); err != nil {
				return err
			}
		}
		text, err := p.Decrypt(su.Key, pw)
		if err == nil {
			if !*raw && isTerminal(stdout) {
				text = sanitizeForTerminal(text)
			}
			_, err = io.WriteString(stdout, text)
			return err
		}
		// The paste is already in memory: retrying a wrong password works even
		// for burn-after-reading pastes.
		if !errors.Is(err, client.ErrDecrypt) || !p.Password || attempt == 2 || os.Getenv(envPassword) != "" {
			return err
		}
		fmt.Fprintln(stderr, "wrong password, try again")
		pw = ""
	}
}

func cmdMCP(ctx context.Context, args []string, stderr io.Writer) error {
	fs := newFlagSet("mcp", "mcp [flags]\n\nRuns an MCP server over stdio exposing create_paste and get_paste.\n"+
		"Encryption runs locally: the server never sees the text or the key.", stderr)
	server := fs.String("server", defaultServer(), "server URL (env "+envServer+")")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return fmt.Errorf("%w: unexpected argument %q", errUsage, fs.Arg(0))
	}
	c, err := newClient(strings.TrimSpace(*server))
	if err != nil {
		return err
	}
	s := mcptools.NewServer(&mcptools.LocalBackend{Client: c}, mcptools.Options{Version: version})
	if err := s.Run(ctx, &mcp.StdioTransport{}); err != nil && ctx.Err() == nil {
		return fmt.Errorf("mcp: %w", err)
	}
	return nil
}

// isTerminal reports whether w is a terminal.
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// sanitizeForTerminal makes untrusted text safe to print on a terminal: C0
// and C1 control characters (escape sequences, carriage returns, bells...),
// DEL and bidirectional overrides are replaced by a visible form (^[, \x9b,
// \u202e). Newlines and tabs are kept.
func sanitizeForTerminal(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			fmt.Fprintf(&b, "\\x%02x", s[i])
		case r == '\n' || r == '\t':
			b.WriteRune(r)
		case r < 0x20:
			b.WriteByte('^')
			b.WriteRune(r + 0x40) // r < 0x20
		case r == 0x7f:
			b.WriteString("^?")
		case r >= 0x80 && r <= 0x9f:
			fmt.Fprintf(&b, "\\x%02x", r)
		case r == 0x2028 || r == 0x2029 || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x200e || r == 0x200f || r == 0x061c:
			fmt.Fprintf(&b, "\\u%04x", r)
		default:
			b.WriteRune(r)
		}
		i += n
	}
	return b.String()
}
