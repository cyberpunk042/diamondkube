[DiamondKube](../README.md#guides) › Inside the code

# Inside the code

For anyone who wants to change DiamondKube, or check what it really does. It's one Go program with a plain web page inside. The page needs no build step, except for its styles.

- [Every file, explained](#every-file-explained)
- [The packages](#the-packages)
- [From a click to a policy](#from-a-click-to-a-policy)
- [What happens when](#what-happens-when)
- [Add something](#add-something)
- [How it's tested](#how-its-tested)

## Every file, explained

These pages go through the whole repository, file by file: what each one is for, where to start reading, and what isn't obvious.

| Page | What it covers |
|---|---|
| [Reading the cluster](code/reading.md) | Apps, connections, known tools, images, holes, permissions, and what an attacker could reach |
| [Working out the policies](code/policies.md) | The plan, the rules, the guards for running apps, and every level of the network |
| [Applying, testing and watching](code/applying.md) | Changing a cluster without cutting anyone off, attacking it, and the watcher |
| [Judging the cluster](code/overview.md) | The diamond, several clusters, moving a setup, and the report |
| [The program, the page and the smaller packages](code/packages.md) | The commands, the server, the page, learning, the language model and alerts |
| [The browser demo](code/demo.md) | The pretend cluster, and how the program runs in a web page |
| [The tests](code/tests.md) | What each test makes sure of |
| [The pipeline](code/pipelines.md) | What each job of CI proves, how the image is published, and what to do when a job fails |
| [A cluster to test on a cloud](code/cloud.md) | The Terraform in `deploy/cloud`: what it makes, why, and the validation pass to run on it |
| [The rest of the repository](code/repository.md) | Demo clusters, browser tests, and the documentation |

A test fails if a file is missing there.

## The packages

| Package | What it does | Knows Kubernetes? |
|---|---|---|
| [`main`](../main.go) | The commands: open, `check`, `report`, `clusters`, `compare`, `export`, `watch` and `learn` | A little |
| [`internal/guard`](../internal/guard/doc.go) | The core: reads the cluster, plans, applies, tests, checks | Yes |
| [`internal/web`](../internal/web/doc.go) | The local server, and the page in `static/` | No, it asks `guard` |
| [`internal/rewrite`](../internal/rewrite/doc.go) | Rewrites old Kyverno policies into CEL `ValidatingPolicy` objects | No |
| [`internal/traffic`](../internal/traffic/doc.go) | Learns connections from Cilium and Calico | Only their two networks |
| [`internal/assist`](../internal/assist/doc.go) | Talks to a language model, and cleans what goes in and out | No, on purpose |
| [`internal/mcp`](../internal/mcp/doc.go) | Read-only stdio JSON-RPC MCP server for external AI agents | No, on purpose |
| [`internal/alert`](../internal/alert/doc.go) | Sends to Slack and email | No |
| [`internal/play`](../internal/play/doc.go) | A pretend cluster in memory, for [the browser demo](demo.md) only | It plays Kubernetes |

**Each package has a guide**, in its `doc.go`. It says how the parts work together, what must never happen there, and what each file is for. Start with [the one of `internal/guard`](../internal/guard/doc.go), which also explains the words that the code uses. Read them in your terminal:

```bash
go doc ./internal/guard
```

To read about one function or type, also one that only its package uses:

```bash
go doc -u ./internal/guard BuildPlan
```

**Examples show how to call the main functions**, without a cluster. They run as tests, so they can't be out of date:

| Example | It shows |
|---|---|
| [`BuildPlan`](../internal/guard/example_test.go) | What would happen to an app, and why |
| [`Plan`'s digest](../internal/guard/example_test.go) | That a plan which changed since you saw it can't be applied |
| [`WhyRefused`](../internal/guard/example_test.go) | An error from `kubectl` in plain words |
| [`Recorder`](../internal/traffic/example_test.go) | How a thousand connections become one line |
| [`New`](../internal/alert/example_test.go) | How a message handles text that an attacker chose |

**The page** has its guide at the top of [`app.js`](../internal/web/static/app.js): one object holds the state, one function draws the page from it, and every button names its action.

## From a click to a policy

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/code-dark.svg">
  <img alt="From a click to a policy. The page calls the server, which calls the guard package. Workloads and Facts read the cluster. BuildPlan only computes a plan with a digest. Apply builds the same plan again, compares the digest, and writes. The record is saved, and the review compares it with the cluster later." src="images/code-light.svg">
</picture>

**Reading and deciding are separate.** `Facts` reads. `BuildPlan` only computes: the same input always gives the same plan. So most decisions are tested in milliseconds, without a cluster.

**The digest ties your yes to what you saw.** It's a hash of the whole plan and its effect. `Apply` reads the cluster again and builds the plan again. If one app changed since the preview, the digest differs, and nothing is applied.

**Everything has a label.** What DiamondKube made says `app.kubernetes.io/managed-by: diamondkube`. It never changes or removes anything without that label.

## What happens when

**You open the page.** `Diamond` goes through the eight facets. Each has one function in [`diamond.go`](../internal/guard/diamond.go), named `judge…`, which adds facts and sets a level. If one can't read something, its facet is unknown, and the others still work.

**You look at the preview.** `Workloads` lists your apps. `Facts` finds which tools you have, and who needs whom. `BuildPlan` tests every app against each rule, and lets each file add its policies. An app that would break something gets an exception, or is only watched, always with a reason.

**You apply.** [`apply.go`](../internal/guard/apply.go) goes through these steps. If one fails, it puts everything back:

1. Compare the digest, and see that the tools are ready.
2. Add temporary rules, so that no app is half connected while rules are exchanged. The code calls this the passage. A namespace that was closed stays closed.
3. Add the new policies, then remove the old ones.
4. Wait until the tools use them. For Kyverno, that's when the cluster sends new pods to it. For Tetragon, when every node says so.
5. Take the temporary rules away, and watch the apps for 40 seconds, if the network closes.

**You prove it.** `Prove`, `ProveRuntime` and `ProveConnections` really attack. Each try has a control, so that a refusal means something. Test pods and their namespaces are removed, also those of a run that was interrupted.

**You check, months later.** `Review` compares the saved `Record` with the cluster. It also builds today's plan for the same answers, and says where the two differ: a new app, or a connection that's needed now. [The watcher](watching.md) runs the same function every minute, inside the cluster, with an account that may only read your apps and policies, never change them.

## Add something

Each kind of thing has one list. Add an entry, run `go test ./...`, and the tests say what else belongs to it.

| To add | Put it here | Also needed |
|---|---|---|
| A rule for starting apps | `rules.go` | An unsafe pod for step 6 that breaks only this rule, and a fix in `fix.go` if there's a safe one |
| A limit for running apps | `Guards` in `runtime.go` | A harmless attack in `attack`. Both tools get it from the same entry |
| A tool that limits running apps | `keepers` in `keeper.go` | Functions that write its policies and read them back. See `tetragon.go` |
| A tool that needs access to nodes | `nodeTools` in `exceptions.go` | Its maker's files in `demo/node-tools.sh`, which CI tests against |
| A tool with connections that no setting shows | `tools` in `tools.go` | Its usual namespace in `toolSpaces`, in `deny.go` |
| An Ingress controller | `fronts` in `ways.go` | A real one in `demo/doors.sh`, and a line in CI's `visitors` job |
| A part of the cluster itself | `systemParts` in `system.go` | What it needs, read in its own source |
| A question on the page | `internal/web/static/` and a route in `server.go` | `node ui/actions.js` checks that every button does something |

**Before you write a rule, read the tool's source or try it.** Several of our limits exist only because the documentation didn't mention what really happened. When that was the case, a comment says what we saw, and with which version.

## How it's tested

| Kind | Where | Runs |
|---|---|---|
| Decisions, without a cluster | `*_test.go` | On your computer, in seconds |
| Real tools in real clusters | `*_cluster_test.go`, with the build tag `cluster` | In CI, one job for each combination of tools |
| The page, clicked through in a browser | `ui/e2e*.js` | In CI, on the same clusters |
| The code's own comments | [`docs_test.go`](../docs_test.go) | With the first kind. It fails if a function longer than a few lines has no comment, or a type, or a function of the page, or if a guide misses a file |

[Development](development.md) has the commands.
