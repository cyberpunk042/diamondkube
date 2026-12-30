//go:build !js

package assist

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"
)

// claude talks to Anthropic, through its own library.
type claude struct {
	c anthropic.Client
	s Settings
}

// newClaude prepares the library.
func newClaude(s Settings) provider {
	o := []option.RequestOption{option.WithBaseURL(s.URL), option.WithHTTPClient(client()), option.WithMaxRetries(1)}
	if s.Key != "" {
		// Only this key, not whatever else the environment holds.
		o = append(o, option.WithoutEnvironmentDefaults(), option.WithAPIKey(s.Key))
	} else if claudeEnvKeyFor(s.URL) != "" {
		// The environment's key may answer Anthropic itself, and nowhere else.
		o = append(o, option.WithAPIKey(claudeEnvKeyFor(s.URL)))
	}
	return &claude{anthropic.NewClient(o...), s}
}

// claudeEnvKeyFor is the key the environment holds for Anthropic, only for Anthropic's own address.
func claudeEnvKeyFor(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() != "api.anthropic.com" {
		return ""
	}
	if k := os.Getenv("ANTHROPIC_API_KEY"); k != "" {
		return k
	}
	return os.Getenv("ANTHROPIC_AUTH_TOKEN")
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
