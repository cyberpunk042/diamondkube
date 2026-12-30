package alert

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Item is one thing in a message.
type Item struct {
	Title  string `json:"title"`
	Detail string `json:"detail,omitempty"`
}

// Message is what a person gets. Its parts are plain text, and may come from a cluster that an
// attacker is in. So each sender makes them harmless in its own way.
type Message struct {
	ID    string    `json:"id"` // stays the same when a message is sent again
	Title string    `json:"title"`
	Items []Item    `json:"items,omitempty"`
	Next  string    `json:"next,omitempty"` // the one next step
	At    time.Time `json:"at"`
	Sent  []string  `json:"sent,omitempty"` // the senders that are done with it
}

const (
	maxItems  = 20
	maxTitle  = 200
	maxDetail = 400
)

// New makes a message with a fixed identity.
func New(at time.Time, title string, items []Item, next string) Message {
	m := Message{Title: tidy(title, maxTitle), Next: tidy(next, maxDetail), At: at.UTC()}
	for i, x := range items {
		if i == maxItems {
			m.Items = append(m.Items, Item{Title: fmt.Sprintf("And %d more", len(items)-maxItems)})
			break
		}
		m.Items = append(m.Items, Item{tidy(x.Title, maxTitle), tidy(x.Detail, maxDetail)})
	}
	b, _ := json.Marshal(m)
	sum := sha256.Sum256(b)
	m.ID = hex.EncodeToString(sum[:16])
	return m
}

// Test is a message that only shows that messages arrive.
func Test(at time.Time) Message {
	return New(at, "DiamondKube can reach you here", nil, "This is only a test. Nothing is wrong.")
}

// tidy keeps text on one line and short. It also drops marks that change how other text is read.
func tidy(s string, most int) string {
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }), " ")
	if r := []rune(s); len(r) > most {
		return string(r[:most]) + "…"
	}
	return s
}

// text writes the items as plain lines. change escapes what the service would read as formatting, so that
// the name of an app can't become a link.
func (m Message) text(change func(string) string, bold, bullet string) string {
	var b strings.Builder
	for _, x := range m.Items {
		fmt.Fprintf(&b, "%s %s%s%s\n", bullet, bold, change(x.Title), bold)
		if x.Detail != "" {
			fmt.Fprintf(&b, "   %s\n", change(x.Detail))
		}
	}
	if m.Next != "" {
		fmt.Fprintf(&b, "\n%s\n", change(m.Next))
	}
	return b.String()
}

// Text is the message for a terminal or a plain email.
func (m Message) Text() string {
	return m.Title + "\n\n" + m.text(func(s string) string { return s }, "", "-")
}

// Sender delivers messages in one way.
type Sender interface {
	Name() string
	Send(context.Context, Message) error
}

// Problem says why a message wasn't delivered. It never holds an address or a key.
type Problem struct {
	What    string
	After   time.Duration // the other side asked to wait this long
	Useless bool          // this message will never be accepted, so don't try it again
}

// Error returns what went wrong, in words for people.
func (p *Problem) Error() string { return p.What }

// Senders reads who to tell. get returns one setting, or "" if it isn't there.
func Senders(get func(name string) (string, error)) ([]Sender, error) {
	v := map[string]string{}
	for _, name := range []string{"slack-webhook", "resend-key", "email-from", "email-to", "resend-url"} {
		s, err := get(name)
		if err != nil {
			return nil, err
		}
		v[name] = strings.TrimSpace(s)
	}
	var out []Sender
	if at := v["slack-webhook"]; at != "" {
		if err := safe(at); err != nil {
			return nil, fmt.Errorf("slack-webhook: %w", err)
		}
		out = append(out, slack{at})
	}
	if v["resend-key"] == "" && v["email-from"] == "" && v["email-to"] == "" {
		return out, nil
	}
	e := email{key: v["resend-key"], url: "https://api.resend.com/emails", from: v["email-from"]}
	if e.key == "" || e.from == "" || v["email-to"] == "" {
		return nil, errors.New("email needs resend-key, email-from and email-to together")
	}
	if strings.ContainsFunc(e.key, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return nil, errors.New("resend-key has characters that a key can't have")
	}
	if at := v["resend-url"]; at != "" {
		// The key is sent as a bearer token to this address, so it is
		// operator-chosen trust: only an https address outside this
		// computer's own network (or plain http to a private one).
		if err := safe(at); err != nil {
			return nil, fmt.Errorf("resend-url: %w", err)
		}
		e.url = at
	}
	if _, err := mail.ParseAddress(e.from); err != nil {
		return nil, fmt.Errorf("email-from isn't an email address: %w", err)
	}
	to, err := mail.ParseAddressList(v["email-to"])
	if err != nil {
		return nil, fmt.Errorf("email-to isn't a list of email addresses: %w", err)
	}
	if len(to) > 50 { // Resend's own limit
		return nil, errors.New("email-to can hold 50 addresses at most")
	}
	for _, a := range to {
		e.to = append(e.to, a.Address)
	}
	return append(out, e), nil
}

// Settings reads each setting from a file in a folder, or from the environment if there's no folder.
func Settings(folder string) func(string) (string, error) {
	return func(name string) (string, error) {
		if folder == "" {
			return os.Getenv("DIAMONDKUBE_" + strings.ToUpper(strings.ReplaceAll(name, "-", "_"))), nil
		}
		b, err := os.ReadFile(filepath.Join(folder, name))
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return string(b), err
	}
}

// safe accepts an encrypted address, or one that doesn't leave your own network.
func safe(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return errors.New("it isn't a web address") // the reason would repeat the address, which is a secret
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	inside := host == "localhost" || strings.HasSuffix(host, ".svc") || strings.HasSuffix(host, ".svc.cluster.local") || (ip != nil && (ip.IsLoopback() || ip.IsPrivate()))
	if u.Scheme != "https" && (u.Scheme != "http" || !inside) {
		return errors.New("it must start with https://")
	}
	return nil
}

// slack sends through an incoming webhook. Its address is the only secret.
type slack struct{ url string }

// Name is how the settings and the diamond call it.
func (slack) Name() string { return "Slack" }

// Slack reads < and > as links and mentions, so a program called "<!channel>" would wake everyone.
var forSlack = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "*", "∗", "`", "'")

// Send posts one message, without previews of links.
func (s slack) Send(ctx context.Context, m Message) error {
	return post(ctx, s.url, nil, map[string]any{
		"text": "*" + forSlack.Replace(m.Title) + "*\n" + m.text(forSlack.Replace, "*", "•"), "unfurl_links": false, "unfurl_media": false,
	})
}

// email sends through Resend's API.
type email struct {
	key, url, from string
	to             []string
}

// Name is how the settings and the diamond call it.
func (email) Name() string { return "Email" }

// Send posts one message. The key for idempotency lets a second try after a lost answer send nothing twice.
func (e email) Send(ctx context.Context, m Message) error {
	return post(ctx, e.url, map[string]string{"Authorization": "Bearer " + e.key, "Idempotency-Key": "diamondkube-" + m.ID},
		map[string]any{"from": e.from, "to": e.to, "subject": m.Title, "text": m.Text()})
}

// A redirect would send the message, and the key, somewhere else.
var client = &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// post sends JSON and reads the answer. Its errors never hold the address, because Slack's is a secret.
func post(ctx context.Context, to string, headers map[string]string, body any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, to, bytes.NewReader(b))
	if err != nil {
		return errors.New("the address can't be used")
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("User-Agent", "diamondkube")
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	a, err := client.Do(r)
	if err != nil {
		if u := (*url.Error)(nil); errors.As(err, &u) { // it repeats the address
			err = u.Err
		}
		return &Problem{What: "it can't be reached: " + tidy(err.Error(), maxTitle)}
	}
	defer a.Body.Close()
	said, _ := io.ReadAll(io.LimitReader(a.Body, 4<<10))
	if a.StatusCode/100 == 2 {
		return nil
	}
	p := &Problem{What: fmt.Sprintf("it answered %d: %s", a.StatusCode, tidy(string(said), maxTitle)),
		Useless: a.StatusCode == http.StatusBadRequest || a.StatusCode == http.StatusUnprocessableEntity || a.StatusCode == http.StatusRequestEntityTooLarge}
	if n, err := strconv.Atoi(a.Header.Get("Retry-After")); err == nil && n > 0 {
		p.After = min(time.Duration(n)*time.Second, time.Hour)
	}
	return p
}
