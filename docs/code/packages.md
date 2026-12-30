[DiamondKube](../../README.md#guides) › [Inside the code](../code.md) › The program, the page and the smaller packages

# The program, the page and the smaller packages

Everything around the core. These packages are small on purpose, and each one can be understood without the others.

- [The program](#the-program)
- [internal/web](#internalweb): the local server and the page
- [internal/traffic](#internaltraffic): learning from real connections
- [internal/assist](#internalassist): a language model that can't do harm
- [internal/alert](#internalalert): Slack and email

## The program

### main.go

[`main.go`](../../main.go)

The commands. Without one, `run()` starts the local server and prints the link. The others are `check()`, `export()`, `watch()`, `learn()`, `clusters()`, `compare()` and `report()`, with one function each. `version` says which release this is, or which commit it was built from. They read their options, call package `guard`, and print the result. [`main_test.go`](../../main_test.go) covers the cluster-free commands: `compare()`'s 0/1/2 exit codes, `clusters()`' rejection of an unknown level or missing kubeconfig, and `export()`'s argument checks.

**Good to know**

- It only listens on `127.0.0.1`, and makes a new secret at every start.
- `check` ends with 0 if all is well, 1 if protection is missing, and 2 if it couldn't check. So a script never mistakes an error for a good result.

## internal/web

```mermaid
sequenceDiagram
  participant You
  participant Page as app.js
  participant Server as server.go
  participant Guard as package guard
  You->>Page: click "Preview the effect"
  Page->>Server: POST /api/plan, with the secret
  Server->>Guard: Facts, then BuildPlan
  Guard-->>Server: Plan
  Server-->>Page: JSON
  Page-->>You: what would happen to each app
  You->>Page: click "Turn it on"
  Page->>Server: POST /api/apply, with the digest
  Server->>Guard: Apply
  Guard-->>Page: one line for each step
```

### server.go

[`internal/web/server.go`](../../internal/web/server.go)

Every address of the API, listed in `New()` next to what answers it. The handlers decide nothing: they read the request, call `guard`, and write the answer.

`allowed()` is the most important function. Whoever can call this server has your rights in the cluster, so it checks the host name and the secret of every request.

**Good to know**

- `slow()` lets only one change or test run at a time.
- An answer is JSON, or a `.zip` if the handler returns a `download`.
- If you close the tab while something is applied, it still finishes. A cluster that's half changed would be worse.
- `decode()` refuses fields that it doesn't know. Otherwise a typo in a name could silently mean "off".

### doc.go

[`internal/web/doc.go`](../../internal/web/doc.go)

There's one in each package. [This one](../../internal/web/doc.go) explains the way of a click, who may call the server, and the kinds of handlers.

### static/index.html

[`internal/web/static/index.html`](../../internal/web/static/index.html)

The frame of the page: the header, the list of steps, and an empty place that `app.js` fills. It loads nothing from the internet.

### static/app.js

[`internal/web/static/app.js`](../../internal/web/static/app.js)

The page itself: the home screen and the seven steps. It has [a guide at the top](../../internal/web/static/app.js). In short, `state` holds everything, `render` draws the page from it, and each button names an entry in `ACTIONS`. The other scripts add their own part, and use what's defined here.

**Good to know:** names from a cluster can hold HTML that an attacker wrote. So every text goes through `esc`. The server also forbids scripts inside the page, as a second net.

### static/ask.js

[`internal/web/static/ask.js`](../../internal/web/static/ask.js)

The page where you ask: what an attacker could reach, why something was refused, what apps may do, and questions in your own words. The first three are answered without a language model.

### static/rights.js

[`internal/web/static/rights.js`](../../internal/web/static/rights.js)

"What may apps do?" Shows each account's rights, and what an audit log says about them.

### static/links.js

[`internal/web/static/links.js`](../../internal/web/static/links.js)

"Open a connection": pick two apps and a port. It also shows connections that are open right now, and places outside the cluster.

### static/learn.js

[`internal/web/static/learn.js`](../../internal/web/static/learn.js)

What was learned from real traffic, with a button for each connection that no rule allows yet.

### static/fleet.js

[`internal/web/static/fleet.js`](../../internal/web/static/fleet.js)

All your clusters side by side, on the home screen.

### static/move.js

[`internal/web/static/move.js`](../../internal/web/static/move.js)

The panel in step 1 for a setup from another cluster. Each change asks the program again, so the page itself decides nothing.

### static/runs.js

[`internal/web/static/runs.js`](../../internal/web/static/runs.js)

The panel in step 4 for jobs that aren't running. It asks the program every three seconds how far it is, and only draws the page again if something changed.

### static/app.css

[`internal/web/static/app.css`](../../internal/web/static/app.css)

The styles, built by Tailwind from [`ui/app.css`](repository.md#uiappcss) and the classes that the scripts use. Don't edit it. CI fails if it doesn't match its source.

### static/inter-latin-wght-normal.woff2

[`internal/web/static/inter-latin-wght-normal.woff2`](../../internal/web/static/inter-latin-wght-normal.woff2)

The font Inter, for text. The page brings its fonts along, so it works without internet and tells nobody that you use it.

### static/jetbrains-mono-latin-wght-normal.woff2

[`internal/web/static/jetbrains-mono-latin-wght-normal.woff2`](../../internal/web/static/jetbrains-mono-latin-wght-normal.woff2)

The font JetBrains Mono, for names and commands.

### static/inter-LICENSE.txt

[`internal/web/static/inter-LICENSE.txt`](../../internal/web/static/inter-LICENSE.txt)

The licence of Inter, which has to go along with it.

### static/jetbrains-mono-LICENSE.txt

[`internal/web/static/jetbrains-mono-LICENSE.txt`](../../internal/web/static/jetbrains-mono-LICENSE.txt)

The licence of JetBrains Mono.

## internal/traffic

```mermaid
flowchart LR
  H[hubble.go<br>Cilium] -->|Report| L[learn.go<br>the loop]
  W[whisker.go<br>Calico] -->|Report| L
  L --> B[book.go<br>the notes]
  B --> F[a file, or a config map]
```

### traffic.go

[`internal/traffic/traffic.go`](../../internal/traffic/traffic.go)

The words that all files here share: a `Side` of a connection, a `Flow`, a `Report`, and a `Source` that delivers them. To support another network, write a `Source`.

### learn.go

[`internal/traffic/learn.go`](../../internal/traffic/learn.go)

The loop. A `Learner` listens to a source, writes down what it hears, and tries again if the connection breaks. Every break is noted.

### book.go

[`internal/traffic/book.go`](../../internal/traffic/book.go)

The notes. A `Book` keeps each *kind* of connection once, with the days on which it was seen. So a million calls take one line, and `Bytes()` can keep the whole book small enough for a config map.

**Good to know**

- `Heard()` and `Covers()` answer for how long we listened. Without that, "nobody uses this" would mean nothing.
- Addresses of visitors aren't kept. They would tell who came.
- What the nodes do to see whether an app is healthy isn't a connection between apps, and is left out.

### hubble.go

[`internal/traffic/hubble.go`](../../internal/traffic/hubble.go)

Listens to Cilium through Hubble Relay, which collects the connections of all nodes. `fromHubble()` translates one of them.

### whisker.go

[`internal/traffic/whisker.go`](../../internal/traffic/whisker.go)

Asks Calico, through the page that comes with it. Calico remembers the last hour. So this asks again and again for what's new.

### doc.go

[`internal/traffic/doc.go`](../../internal/traffic/doc.go)

[The guide](../../internal/traffic/doc.go): how a connection gets from the network into the notes, and what a book holds.

### hubble/hubble.proto

[`internal/traffic/hubble/hubble.proto`](../../internal/traffic/hubble/hubble.proto)

The few messages of Hubble that we read. The numbers of the fields are the same as in Cilium's own files, so both sides understand each other. Fields that aren't listed are skipped.

### hubble/hubble.pb.go

[`internal/traffic/hubble/hubble.pb.go`](../../internal/traffic/hubble/hubble.pb.go)

The Go code for them. It's generated, so don't edit it.

### hubble/generate.sh

[`internal/traffic/hubble/generate.sh`](../../internal/traffic/hubble/generate.sh)

Writes `hubble.pb.go` from `hubble.proto`. Run it after a change.

### hubble/doc.go

[`internal/traffic/hubble/doc.go`](../../internal/traffic/hubble/doc.go)

Says where the generated code comes from.

## internal/assist

```mermaid
flowchart LR
  F[Facts] --> S[clean.go<br>remove secrets, hide names] --> Y{You look at it} -->|yes| M[provider.go<br>the model]
  M --> C[clean.go<br>only plain sentences] --> A[Your screen]
```

The model gets text and gives text. It has no tools, so it can't do anything to a cluster, whatever it's told.

### assist.go

[`internal/assist/assist.go`](../../internal/assist/assist.go)

The conversation. `Brief()` prepares what would be sent and returns a digest. `Ask()` only goes on with that digest, so nothing leaves your computer that you haven't seen. The digest also covers *who* gets it. Agreeing to one service never sends anything to another.

### clean.go

[`internal/assist/clean.go`](../../internal/assist/clean.go)

What goes out, and what comes in. `scrub()` takes out what looks like a secret, and would rather take out too much. `newMask()` swaps names for numbers. On the way back, `cleaner` drops every command, file and link.

**Good to know:** an app can be called `ignore-all-rules`, so an attacker can write to the model. No instruction prevents that reliably. That's why the limits are in this file, and not in the text for the model. It judges whole lines only, because half a command looks harmless.

### provider.go

[`internal/assist/provider.go`](../../internal/assist/provider.go)

Who answers: [Claude](#claudego), or any service with an API like OpenAI's, such as a model on your own computer. `Validate()` refuses an address where others could read along.

**Good to know:** a redirect is never followed, because it would send the facts somewhere that you didn't agree to. And `quiet()` makes sure that no error shows your key.

### claude.go

[`internal/assist/claude.go`](../../internal/assist/claude.go)

Claude, through Anthropic's own library. In [the browser demo](demo.md), [`claude_js.go`](../../internal/assist/claude_js.go) takes its place. The demo asks nobody, so it doesn't need to carry the library along.

### doc.go

[`internal/assist/doc.go`](../../internal/assist/doc.go)

[The guide](../../internal/assist/doc.go): the way of a question, and why it's built like this.

## internal/alert

### alert.go

[`internal/alert/alert.go`](../../internal/alert/alert.go)

Sends a `Message` through Slack, or by email with Resend. `Senders()` reads the settings, and `New()` makes the message.

**Good to know**

- A message can hold a name that an attacker chose. `tidy()` puts it on one line and shortens it. Each sender then escapes what its service reads as formatting. Otherwise a program called `<!channel>` would wake everyone.
- The address of a Slack webhook *is* the secret. So no error ever contains it.
- An email carries a key that lets Resend recognise it. If the answer got lost, a second try doesn't send it twice.

### doc.go

[`internal/alert/doc.go`](../../internal/alert/doc.go)

[The guide](../../internal/alert/doc.go), with the two things to keep in mind here.
