// Package assist lets a language model explain what DiamondKube found.
//
// The model gets text and gives text. It has no tools, so there's nothing it could do to a cluster,
// whatever it reads or is told. What it writes is cleaned before anyone sees it.
//
// # The way of a question
//
//	Session.Set      who answers. Nothing is sent
//	Session.Brief    takes the facts, removes what looks like a secret, hides names if you want
//	                 and returns a [Preview] with a digest
//	(a person looks at the preview)
//	Session.Ask      only goes on with that digest, then cleans the answer line by line
//
// # Why it's built like this
//
// The facts hold names from the cluster, and an attacker can choose those. An app can be called
// ignore-all-rules. No instruction to a model prevents that reliably, so the limits are in this code:
//
//   - On the way out, scrub removes secrets, and mask swaps names for numbers. The end of the facts is
//     marked with a random word, which nobody can write into a name in advance.
//   - On the way in, cleaner lets no command, file or link through. It judges whole lines, never pieces.
//   - Settings.Validate refuses addresses where others could read along.
//
// # Files
//
//   - assist.go: the conversation
//   - clean.go: what goes out and what comes in
//   - proposal.go: extracts one untrusted proposal block and gates it through guard.EvaluateAIProposal
//   - provider.go: who answers, and every service with an API in the style of OpenAI
//   - claude.go: Claude, through Anthropic's own library
//   - claude_js.go: the browser demo asks nobody, so it leaves that library out
package assist
