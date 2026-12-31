[DiamondKube](../../README.md#guides) › [Inside the code](../code.md) › Judging the cluster

# Judging the cluster

These files of `internal/guard` answer "how well is this cluster protected?", each for another reader: you, your colleagues with several clusters, an auditor, and a language model. None of them changes anything.

```mermaid
flowchart LR
  K[(Cluster)] --> D[diamond.go<br>eight facets]
  D --> H[The home screen]
  D --> F[fleet.go<br>several clusters]
  D --> R[report.go<br>for an auditor]
  D --> B[brief.go<br>for a language model]
  K --> Y[ready.go<br>for production]
  Y --> H
```

### diamond.go

[`internal/guard/diamond.go`](../../internal/guard/diamond.go)

The eight facets, and how each is judged. A facet has three goals, one for each level: baseline, intermediary and zero trust. The lowest facet decides the level of the cluster, because that's where an attacker goes.

`Diamond()` calls one `judge…` function for each facet. A judge collects facts with `say()`, sets a level, and may name the next step. It reads the *live* cluster and whoever's rules are there. So Kyverno's standard policies or your own network rules count just like ours.

**Good to know**

- If one facet can't be read, it says why and counts as nothing. The others still work.
- `letsEverythingOut()` and `broad()` exist because a rule can be there and still allow nearly everything. That isn't protection.
- `order` decides what to do first among facets of the same level: what an attacker gains the most from.

**To add a facet,** add an entry to `facets` and write its judge. The page, the report and the view of several clusters pick it up by themselves.

### ready.go

[`internal/guard/ready.go`](../../internal/guard/ready.go)

What else a cluster needs before you rely on it. That doesn't change its level. What happens to your protection if a node stops? If Kyverno needs more memory? If Kubernetes moves to another address?

`judgeReady()` answers all of these. `kyvernoStays()` counts copies, nodes and disruption budgets. `kyvernoFits()` compares Kyverno's memory with the size of your cluster. `reviewAddress()` notices that Kubernetes answers at an address that the saved rules don't allow.

### fleet.go

[`internal/guard/fleet.go`](../../internal/guard/fleet.go)

Several clusters side by side, the weakest first. `Fleet()` runs the diamond on each context in your kubeconfig, a few at a time, and keeps only the short version. A cluster that doesn't answer within 45 seconds says so, and doesn't hold up the others.

**Good to know:** `Contexts()` only reads your kubeconfig. No cluster is contacted before you ask for it.

### legacy.go

[`internal/guard/legacy.go`](../../internal/guard/legacy.go)

Policies of Kyverno's first kind, which version 1.20 keeps but doesn't run. `Retired()` reads them, lets [`internal/rewrite`](packages.md#internalrewrite) write the new ones, and tries each on what's in the cluster. `Replace()` puts them in, and `Unreplace()` takes them out again. Neither touches an object without our label, or an old policy.

**Good to know**

- `oldPolicies()` counts a policy as replaced only if every rule has a new one here, and one that blocked has one that blocks. So a rule that needs a person keeps the gap open until its old policy is deleted.
- `kinds()` asks the cluster what it calls each kind, so rules about custom objects work too.

### move.go

[`internal/guard/move.go`](../../internal/guard/move.go)

A setup from another cluster, looked at from this one, and the differences between two setups. `Move()` reads what's here. `move()` then decides for each answer whether it fits, needs you, or is missing, and `Compare()` only reads the two files.

Both work with `openings()`: every answer that names a namespace, an app, an address or a door, each as a text for people and a function that adds it again, maybe under another name.

**Good to know**

- What isn't here is never carried over, not even if the page asks for it. A rule for something missing would wait for whoever takes that name.
- `alike()` only suggests a name. Nothing uses it before you agree.
- **To add an answer to the setup that names something,** also add it to `openings()`. `TestEveryAnswerMoves` fails if you forget.

### report.go

[`internal/guard/report.go`](../../internal/guard/report.go)

The report for an auditor. It has three parts: what the cluster refused when we tried it, section 5 of the CIS Kubernetes Benchmark, and how the diamond relates to two standards of NIST.

`attempts()` asks the cluster to start a dangerous pod of each kind in each namespace with apps, as a dry run. `cis()` goes through the benchmark, and `answer()` reports for each point of a standard how far the facets are that belong to it. The weakest one counts.

**Good to know**

- Each `danger` is dangerous in only one way, or a refusal would prove something else.
- `refusal()` tells a real no from an error. A lost connection must not look like protection.
- The questions are in our own words, because the CIS doesn't allow copies of its text.
- The report says what it can't judge. `rightsControls()` lists who has a permission, and leaves it to people to decide whether that's too much.

### report_page.go

[`internal/guard/report_page.go`](../../internal/guard/report_page.go)

Turns the report into one HTML file, which opens without a network and prints well.

### report.html

[`internal/guard/report.html`](../../internal/guard/report.html)

The template for that file. It's filled by Go's `html/template`, which escapes every name from the cluster. The page also forbids itself to load or run anything.

### brief.go

[`internal/guard/brief.go`](../../internal/guard/brief.go)

Writes down the same facts as plain sentences, for [package `assist`](packages.md#internalassist). `Brief()` puts the most dangerous apps first, and stops at a fixed length. What no longer fits is counted, so that the model can't believe that it knows everything.

**Good to know:** it holds no secrets, settings or environment variables. `names` lists what the cluster calls its own things, so that they can be hidden before anything leaves your computer.

### doc.go

[`internal/guard/doc.go`](../../internal/guard/doc.go)

[The guide of the package](../../internal/guard/doc.go), which `go doc ./internal/guard` shows: the way of a change, the words that the code uses, and the rules for writing it. A test fails if it forgets a file.
