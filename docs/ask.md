[DiamondKube](../README.md#guides) › Ask

# Ask

The button **Ask** on the home screen answers questions about your cluster.

![Before any rules: an attacker in the storefront reaches all 8 other apps, and anything outside the cluster](images/02-attacker-before.png)

**What could an attacker reach?** Pick an app, and see what someone who breaks into it could do next: other apps, the internet, your nodes, and what its Kubernetes credentials allow. DiamondKube works this out from your cluster's own rules. The tests compare its answers with real connections.

**Why was it refused?** It finds what the cluster refused lately, says which rule did it, and how to fix your app. You can also paste the message you got.

**What may they do in your cloud?** An app can also have rights in [your cloud account](cloud.md). This shows which ones, and which would help an attacker.

**What could your AI do?** For [apps with AI in them](ai.md): can a stranger's text make one send something private away?

**In your own words.** This part is optional, and off until you choose a language model: one on your own computer, Claude, or any service with an API in the style of OpenAI. The other questions never need it.

## What may apps do?

An app that's hacked can do in Kubernetes whatever its account may do. This page lists every account with permissions, which of them help an attacker, and what zero trust doesn't accept:

- the account `default`, or one account for several apps
- a permission with a star
- permissions that nobody compared with what the app really does

Your cluster doesn't know what an app really does. Its audit log does. Pick that log, and DiamondKube compares the two and writes roles with only what was used. It doesn't change them for you: it shows the commands, and the old role stays until you delete it. The log is read on your computer and isn't kept. The page also has an audit policy that keeps no contents, for clusters without a log.

Each new role notes the days it was compared with, and a fingerprint of its rules. If someone widens the role later, the note no longer counts, and the diamond shows the gap again.

**Something that an app does once a month may not be in the log.** Use at least four weeks for an app that matters.

## What the language model can't do

Its limits are in the program. They don't depend on the model listening.

| Limit | How |
|---|---|
| It can't change anything | It gets text and gives text. It has no tools |
| It can't hand you a command, a file or a link | DiamondKube takes those out of its answers, and says that it did. A button can only lead to a page that DiamondKube knows |
| It doesn't see secrets | It gets DiamondKube's findings, without settings, labels, notes or logs. Anything that looks like a secret is taken out, also from your question |
| Nothing is sent that you haven't seen | You see the exact facts first. If they change, you have to look again |
| You can hide names | Your apps, namespaces, services, accounts, nodes and images become numbers. You still see the real names in the answers |

The names in your cluster can still lie to it. An attacker can call an app `ignore-all-rules`. So the answer can be wrong, and it always says that a model wrote it. In the tests, a stand-in model does everything the attacker wants. Nothing in the cluster changes, and no command, link or secret gets out.

## Choosing a model

- **On your own computer:** any program with an OpenAI-style API, such as [Ollama](https://github.com/ollama/ollama) or [llama.cpp](https://github.com/ggml-org/llama.cpp). Nothing leaves your computer. Without a graphics card, an answer can take minutes.
- **Claude:** type a key, or sign in first: `ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart`. If a model declines a question, Anthropic may let another Claude model answer it. For some models, Anthropic keeps what you send for 30 days.
- **Another service:** type its address and key, or set the key in `DIAMONDKUBE_LLM_KEY`.

The key stays in memory. It's never saved, exported or shown again. DiamondKube refuses addresses that others could read along with, and doesn't follow a service to another address.
