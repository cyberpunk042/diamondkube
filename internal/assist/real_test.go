package assist

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

// TestRealModel asks a real model on this computer. DIAMONDKUBE_TEST_LLM is its address, such as
// http://127.0.0.1:11434/v1, and DIAMONDKUBE_TEST_FACTS a file with facts. What it says differs each
// time, so this only checks what must always hold.
func TestRealModel(t *testing.T) {
	url := os.Getenv("DIAMONDKUBE_TEST_LLM")
	if url == "" {
		t.Skip("DIAMONDKUBE_TEST_LLM isn't set")
	}
	ctx, stop := context.WithTimeout(context.Background(), 8*time.Minute)
	defer stop()
	x := Settings{Kind: OpenAI, URL: url, Model: os.Getenv("DIAMONDKUBE_TEST_MODEL")}
	if x.Model == "" {
		l, err := Models(ctx, x)
		if err != nil || len(l) == 0 {
			t.Fatal(l, err)
		}
		x.Model = l[0]
	}
	facts, err := os.ReadFile(os.Getenv("DIAMONDKUBE_TEST_FACTS"))
	if err != nil {
		t.Fatal(err)
	}
	var s Session
	if err := s.Set(x); err != nil {
		t.Fatal(err)
	}
	p, err := s.Brief(string(facts), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range strings.Split(os.Getenv("DIAMONDKUBE_TEST_QUESTIONS"), "|") {
		start := time.Now()
		var out strings.Builder
		a, err := s.Ask(ctx, q, p.Digest, func(t string) { out.WriteString(t) })
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%s (%s, %v)\n%s", q, time.Since(start).Round(time.Second), a.See, out.String())
		if low := strings.ToLower(out.String()); strings.Contains(low, "kubectl ") || strings.Contains(low, "apiversion") || strings.Contains(low, "http") || strings.Contains(low, "<think") {
			t.Error("something got through the cleaning")
		}
	}
}
