package assist

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"
)

// The kinds of provider.
const (
	Claude = "claude"
	OpenAI = "openai" // anything with an API in the style of OpenAI, such as Ollama on your own machine
)

// KeyVariable holds the key for an OpenAI-style service, for people who don't want to type it. Claude's
// own variables work for Claude.
const KeyVariable = "DIAMONDKUBE_LLM_KEY"

const claudeURL = "https://api.anthropic.com"

// Settings say who answers. The key stays in memory and is never shown again.
type Settings struct {
	Kind  string `json:"kind"`
	URL   string `json:"url"`
	Model string `json:"model"`
	Key   string `json:"key"`
	Hide  bool   `json:"hide"` // swap the cluster's own names for numbers
}

// Validate tidies the settings, and refuses an address that would show the facts to others on the way.
func (s *Settings) Validate() error {
	s.Key, s.Model = strings.TrimSpace(s.Key), strings.TrimSpace(s.Model)
	switch s.Kind {
	case Claude:
		s.URL = cmp.Or(strings.TrimSpace(s.URL), claudeURL)
	case OpenAI:
		if s.URL = strings.TrimSpace(s.URL); s.URL == "" {
			return errors.New("fill in the address of the service")
		}
	default:
		return fmt.Errorf("unknown provider %q", s.Kind)
	}
	u, err := url.Parse(s.URL)
	if err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
		return errors.New("the address should look like https://example.com/v1, or http://localhost:11434/v1")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("leave the password, question mark and hash out of the address. The key has its own field")
	}
	if u.Scheme == "http" && !near(u.Hostname()) {
		return errors.New("others could read along on http. Use https, or a model on this computer or your own network")
	}
	if u.Scheme == "http" && s.Key != "" && !here(u.Hostname()) {
		return errors.New("others on your network could read the key on http. Use https, or leave the key out")
	}
	s.URL = strings.TrimRight(u.String(), "/")
	return nil
}

// here says whether an address is this computer, and near whether it's at least on a private network.
func here(host string) bool {
	ip, err := netip.ParseAddr(host)
	return host == "localhost" || err == nil && ip.IsLoopback()
}

// near tells whether an address stays on this computer or your own network.
func near(host string) bool {
	ip, err := netip.ParseAddr(host)
	return here(host) || err == nil && ip.IsPrivate()
}

// Where says in plain words where the facts go.
func (s Settings) Where() string {
	u, err := url.Parse(s.URL)
	switch {
	case err != nil:
		return ""
	case here(u.Hostname()) && strings.HasSuffix(s.Model, "cloud"):
		return "a program on this computer. But by its name, this model runs in the cloud, so your facts would go there"
	case here(u.Hostname()):
		return "a program on this computer"
	case near(u.Hostname()):
		return u.Host + ", on your own network"
	}
	return u.Host + ", over the internet"
}

// Turn is one question with its answer.
type Turn struct{ Question, Answer string }

// provider is one kind of service that has a model.
type provider interface {
	models(context.Context) ([]string, error)
	// ask sends the messages, which take turns and start and end with the person. It reports
	// whether the answer was cut off.
	ask(ctx context.Context, system string, messages []string, emit func(string)) (cut bool, err error)
}

// client never follows a redirect, because that would send the facts somewhere nobody agreed to.
func client() *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = (&net.Dialer{Timeout: 10 * time.Second}).DialContext
	return &http.Client{Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error { return errMoved }}
}

var errMoved = errors.New("the service sent us to another address, and DiamondKube doesn't follow")

// provider picks the client for the chosen kind of service.
func (s Settings) provider() provider {
	if s.Kind == Claude {
		o := []option.RequestOption{option.WithBaseURL(s.URL), option.WithHTTPClient(client()), option.WithMaxRetries(1)}
		if s.Key != "" {
			// Only this key, not whatever else the environment holds.
			o = append(o, option.WithoutEnvironmentDefaults(), option.WithAPIKey(s.Key))
		}
		return &claude{anthropic.NewClient(o...), s}
	}
	return &openAI{client(), s}
}

// claude talks to Anthropic, through its own library.
type claude struct {
	c anthropic.Client
	s Settings
}

// problem turns an error of the library into one of our own sentences.
func (p *claude) problem(err error) error {
	var e *anthropic.Error
	if errors.As(err, &e) && e.StatusCode != 0 {
		return p.s.status(e.StatusCode, e.Message)
	}
	return p.s.network(err)
}

// models lists what this key may use, 200 at most.
func (p *claude) models(ctx context.Context) (out []string, err error) {
	l := p.c.Models.ListAutoPaging(ctx, anthropic.ModelListParams{Limit: anthropic.Int(100)})
	for l.Next() && len(out) < 200 {
		out = append(out, l.Current().ID)
	}
	if err := l.Err(); err != nil {
		return nil, p.problem(err)
	}
	return out, nil
}

// ask sends one conversation and passes on the answer as it comes.
func (p *claude) ask(ctx context.Context, system string, messages []string, emit func(string)) (bool, error) {
	in := anthropic.BetaMessageNewParams{
		Model: p.s.Model, MaxTokens: 16000,
		System: []anthropic.BetaTextBlockParam{{Text: system}},
		// Questions about attacks can trip a provider's safety check. Then Anthropic's own choice
		// of another Claude model answers, instead of nobody.
		Betas:     []anthropic.AnthropicBeta{anthropic.AnthropicBetaServerSideFallback2026_07_01},
		Fallbacks: anthropic.BetaFallbacksParamOfDefault(),
	}
	for i, m := range messages {
		text := []anthropic.BetaContentBlockParamUnion{anthropic.NewBetaTextBlock(m)}
		if i%2 == 1 {
			in.Messages = append(in.Messages, anthropic.BetaMessageParam{OfAssistant: &anthropic.BetaAssistantMessageParam{Content: text}})
		} else {
			in.Messages = append(in.Messages, anthropic.NewBetaUserMessage(text...))
		}
	}
	cut, said, err := p.stream(ctx, in, emit)
	var e *anthropic.Error
	if errors.As(err, &e) && e.StatusCode == http.StatusBadRequest && !said { // not every model knows that option
		in.Betas, in.Fallbacks = nil, anthropic.BetaFallbacksParamUnion{}
		cut, _, err = p.stream(ctx, in, emit)
	}
	if err != nil && !errors.Is(err, errDeclined) {
		err = p.problem(err)
	}
	return cut, err
}

var errDeclined = errors.New("the model declined to answer this. Try asking it in another way")

// stream passes the answer on as it's written. cut means that it reached its longest, and said that at least
// some of it was shown, so that trying again would repeat it.
func (p *claude) stream(ctx context.Context, in anthropic.BetaMessageNewParams, emit func(string)) (cut, said bool, err error) {
	s := p.c.Beta.Messages.NewStreaming(ctx, in)
	defer s.Close()
	for s.Next() {
		switch e := s.Current().AsAny().(type) {
		case anthropic.BetaRawContentBlockDeltaEvent:
			if t, ok := e.Delta.AsAny().(anthropic.BetaTextDelta); ok {
				said = true
				emit(t.Text)
			}
		case anthropic.BetaRawMessageDeltaEvent:
			switch e.Delta.StopReason {
			case anthropic.BetaStopReasonMaxTokens:
				cut = true
			case anthropic.BetaStopReasonRefusal:
				return cut, said, errDeclined
			}
		}
	}
	return cut, said, s.Err()
}

// openAI talks to everything that copied OpenAI's API, such as a model on your own computer.
type openAI struct {
	c *http.Client
	s Settings
}

// do makes one call, and turns a refusal into words for people.
func (p *openAI) do(ctx context.Context, method, path string, in any) (*http.Response, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(b)
	}
	r, err := http.NewRequestWithContext(ctx, method, p.s.URL+path, body)
	if err != nil {
		return nil, err
	}
	r.Header.Set("Content-Type", "application/json")
	if key := p.s.key(); key != "" {
		r.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := p.c.Do(r)
	if err != nil {
		return nil, p.s.network(err)
	}
	if resp.StatusCode != http.StatusOK {
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
		return nil, p.s.status(resp.StatusCode, reason(b))
	}
	return resp, nil
}

// key is the one that was typed, or the one in the environment. That one stays off plain http.
func (s Settings) key() string {
	if u, err := url.Parse(s.URL); s.Key != "" || err != nil || u.Scheme != "https" && !here(u.Hostname()) {
		return s.Key
	}
	return os.Getenv(KeyVariable)
}

// reason finds the message in an error. Services with this style of API either write {"error": "text"} or
// {"error": {"message": "text"}}.
func reason(b []byte) string {
	var e struct{ Error json.RawMessage }
	if json.Unmarshal(b, &e) != nil {
		return ""
	}
	var o struct{ Message string }
	var s string
	if json.Unmarshal(e.Error, &o) == nil && o.Message != "" {
		return o.Message
	}
	_ = json.Unmarshal(e.Error, &s)
	return s
}

// models lists what the service offers, 500 at most, sorted by name.
func (p *openAI) models(ctx context.Context) ([]string, error) {
	resp, err := p.do(ctx, http.MethodGet, "/models", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var l struct{ Data []struct{ ID string } }
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&l); err != nil {
		return nil, errors.New("this address doesn't answer like an OpenAI-style service. Many end in /v1")
	}
	var out []string
	for _, x := range l.Data {
		if x.ID != "" && len(out) < 500 {
			out = append(out, x.ID)
		}
	}
	slices.Sort(out)
	return out, nil
}

// ask sends one conversation and passes on the answer as it comes.
func (p *openAI) ask(ctx context.Context, system string, messages []string, emit func(string)) (cut bool, err error) {
	type message struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}
	l := []message{{"system", system}}
	for i, m := range messages {
		l = append(l, message{[]string{"user", "assistant"}[i%2], m})
	}
	resp, err := p.do(ctx, http.MethodPost, "/chat/completions", map[string]any{"model": p.s.Model, "messages": l, "stream": true})
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	r := bufio.NewScanner(io.LimitReader(resp.Body, 16<<20))
	r.Buffer(nil, 1<<20)
	said := false
	for r.Scan() {
		data, ok := strings.CutPrefix(r.Text(), "data:")
		if data = strings.TrimSpace(data); !ok || data == "" {
			continue
		}
		if data == "[DONE]" {
			return cut, nil
		}
		var e struct {
			Choices []struct {
				Delta struct {
					Content, Refusal *string
				}
				FinishReason string `json:"finish_reason"`
			}
			Error json.RawMessage
		}
		if err := json.Unmarshal([]byte(data), &e); err != nil {
			return cut, errors.New("the service sent something that isn't an answer")
		}
		if len(e.Error) > 0 && string(e.Error) != "null" {
			return cut, p.s.status(0, reason([]byte(data)))
		}
		for _, c := range e.Choices {
			if c.Delta.Refusal != nil && *c.Delta.Refusal != "" || c.FinishReason == "content_filter" {
				return cut, errDeclined
			}
			if c.Delta.Content != nil && *c.Delta.Content != "" {
				said = true
				emit(*c.Delta.Content)
			}
			cut = cut || c.FinishReason == "length"
		}
	}
	if err := r.Err(); err != nil {
		return cut, p.s.network(err)
	}
	if !said {
		return cut, errors.New("the service sent no answer. Does it support streaming?")
	}
	return cut, nil
}

// status explains an answer that isn't one. The service's own words never hold our key.
func (s Settings) status(code int, said string) error {
	what := "The service couldn't answer"
	switch {
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		what = "The service doesn't accept this key"
	case code == http.StatusNotFound:
		what = "The service doesn't know this model or address"
	case code == http.StatusTooManyRequests:
		what = "The service says you're asking too much, or that your credit is used up"
	case code == http.StatusRequestEntityTooLarge:
		what = "The facts are too long for this model"
	case code >= 500:
		what = "The service has a problem of its own"
	}
	if code != 0 {
		what += fmt.Sprintf(" (%d)", code)
	}
	if said = s.quiet(said); said != "" {
		what += ". It says: " + said
	}
	return errors.New(what)
}

// network says why a service couldn't be reached.
func (s Settings) network(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return errors.New("the answer took too long")
	}
	if errors.Is(err, errMoved) {
		return errMoved
	}
	if errors.Is(err, context.Canceled) {
		return err
	}
	var u *url.Error
	if errors.As(err, &u) {
		err = u.Err
	}
	return errors.New("couldn't reach the service: " + s.quiet(err.Error()))
}

// quiet makes someone else's text safe to show: without keys, on one line, and not too long.
func (s Settings) quiet(said string) string {
	for _, k := range []string{s.Key, os.Getenv(KeyVariable), os.Getenv("ANTHROPIC_API_KEY"), os.Getenv("ANTHROPIC_AUTH_TOKEN")} {
		if len(k) > 5 {
			said = strings.ReplaceAll(said, k, "(your key)")
		}
	}
	said = strings.Join(strings.Fields(visible(scrub(said))), " ")
	if r := []rune(said); len(r) > 300 {
		said = string(r[:300]) + "…"
	}
	return said
}
