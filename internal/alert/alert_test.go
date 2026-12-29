package alert

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type got struct {
	header http.Header
	body   map[string]any
}

// other plays Slack or Resend.
func other(t *testing.T, status int, header map[string]string, answer string) (string, *[]got) {
	t.Helper()
	var all []got
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		x := got{header: r.Header}
		if err := json.Unmarshal(b, &x.body); err != nil {
			t.Error(err)
		}
		all = append(all, x)
		for k, v := range header {
			w.Header().Set(k, v)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, answer)
	}))
	t.Cleanup(s.Close)
	return s.URL + "/services/T0/B0/hush", &all
}

func senders(t *testing.T, v map[string]string) []Sender {
	t.Helper()
	out, err := Senders(func(n string) (string, error) { return v[n], nil })
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSlack(t *testing.T) {
	at, all := other(t, 200, nil, "ok")
	m := New(time.Now(), "Blocked", []Item{{"<!channel> *x*", "a & b\n<https://evil.example|click>\u202e"}}, "Look at it.")
	if err := senders(t, map[string]string{"slack-webhook": at + "\n"})[0].Send(t.Context(), m); err != nil {
		t.Fatal(err)
	}
	text := (*all)[0].body["text"].(string)
	if strings.ContainsAny(text, "<>\u202e") || !strings.Contains(text, "&lt;!channel&gt; ∗x∗") || !strings.Contains(text, "a &amp; b &lt;https://evil.example|click&gt;") || !strings.Contains(text, "Look at it.") {
		t.Errorf("%q", text)
	}
}

func TestEmail(t *testing.T) {
	at, all := other(t, 200, nil, `{"id":"1"}`)
	s := senders(t, map[string]string{"resend-key": "re_hush", "email-from": "DiamondKube <a@example.com>", "email-to": "b@example.com, C <c@example.com>", "resend-url": at})
	m := New(time.Now(), "Blocked", []Item{{"One", "Two"}}, "")
	for range 2 {
		if err := s[0].Send(t.Context(), m); err != nil {
			t.Fatal(err)
		}
	}
	x, y := (*all)[0], (*all)[1]
	if x.header.Get("Authorization") != "Bearer re_hush" || x.body["subject"] != "Blocked" || len(x.body["to"].([]any)) != 2 || !strings.Contains(x.body["text"].(string), "- One\n   Two") {
		t.Errorf("%+v", x)
	}
	if k := x.header.Get("Idempotency-Key"); k == "" || k != y.header.Get("Idempotency-Key") {
		t.Error("sending it again must not make a second email")
	}
}

func TestProblems(t *testing.T) {
	at, _ := other(t, 429, map[string]string{"Retry-After": "30"}, "slow down")
	err := senders(t, map[string]string{"slack-webhook": at})[0].Send(t.Context(), Message{})
	if p := (*Problem)(nil); !errors.As(err, &p) || p.After != 30*time.Second || p.Useless {
		t.Errorf("%+v", err)
	}
	at, _ = other(t, 400, nil, "invalid_payload")
	err = senders(t, map[string]string{"slack-webhook": at})[0].Send(t.Context(), Message{})
	if p := (*Problem)(nil); !errors.As(err, &p) || !p.Useless || !strings.Contains(p.What, "invalid_payload") {
		t.Errorf("%+v", err)
	}
	at, all := other(t, 200, nil, "")
	moved, _ := other(t, 302, map[string]string{"Location": at}, "")
	if err := senders(t, map[string]string{"slack-webhook": moved})[0].Send(t.Context(), Message{}); err == nil || len(*all) > 0 {
		t.Error("it followed a redirect")
	}
	err = slack{"http://127.0.0.1:1/services/hush"}.Send(t.Context(), Message{})
	if err == nil || strings.Contains(err.Error(), "hush") {
		t.Errorf("the address is a secret: %v", err)
	}
}

func TestSettings(t *testing.T) {
	for at, ok := range map[string]bool{"https://hooks.slack.com/services/x": true, "http://hooks.slack.com/x": false, "http://127.0.0.1:1": true, "http://relay.tools.svc:80/x": true,
		"http://10.0.0.1": true, "http://192.0.2.1": false, "ftp://10.0.0.1": false, "hooks.slack.com": false, "https://h\x7f": false} {
		_, err := Senders(func(n string) (string, error) { return map[string]string{"slack-webhook": at}[n], nil })
		if (err == nil) != ok {
			t.Errorf("%s: %v", at, err)
		}
		if err != nil && strings.Contains(err.Error(), at) {
			t.Error("the address is a secret")
		}
	}
	for _, v := range []map[string]string{{"resend-key": "x"}, {"email-to": "a@example.com"}, {"resend-key": "x", "email-from": "nobody", "email-to": "a@example.com"}, {"resend-key": "x\ny", "email-from": "a@example.com", "email-to": "a@example.com"}} {
		if _, err := Senders(func(n string) (string, error) { return v[n], nil }); err == nil {
			t.Errorf("%v was accepted", v)
		}
	}
	if len(senders(t, nil)) != 0 {
		t.Error("nobody to tell")
	}
}

func TestNew(t *testing.T) {
	var items []Item
	for range 50 {
		items = append(items, Item{strings.Repeat("é", 1000), strings.Repeat("x", 1000)})
	}
	m := New(time.Unix(1, 0), "T", items, "")
	if len(m.Items) != maxItems+1 || m.Items[maxItems].Title != "And 30 more" || len([]rune(m.Items[0].Title)) != maxTitle+1 {
		t.Errorf("%d %q", len(m.Items), m.Items[len(m.Items)-1])
	}
	if New(time.Unix(1, 0), "T", items, "").ID != m.ID || New(time.Unix(2, 0), "T", items, "").ID == m.ID {
		t.Error("the identity must follow the message")
	}
}
