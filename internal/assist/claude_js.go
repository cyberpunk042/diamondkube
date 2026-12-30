package assist

// newClaude isn't in the browser demo, which never asks a language model.
func newClaude(s Settings) provider { return &openAI{client(), s} }
