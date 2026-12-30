# Security

DiamondKube has your rights in a cluster while it runs. So a mistake in it can matter a lot, and reports are welcome.

## Report a problem

**Please don't open a public issue for a security problem.** Use [the private form](https://github.com/cyberpunk042/diamondkube/security/advisories/new) instead: *Security*, then *Report a vulnerability*. Only the maintainer can read it.

It helps to know:

- which version you use: `diamondkube version`,
- what an attacker needs, and what they get,
- how to see it, on a test cluster if you can.

Never send a real kubeconfig, password or key. This is a small project without a paid team, so there's no promised time for an answer. You'll be named in the fix if you like.

## What counts

| Please report | Known, and not a secret |
|---|---|
| Someone other than you can use the local page, or gets its secret | Whoever has the link has your rights in the cluster. That's how it works |
| It says that something is protected or was blocked, and that isn't true | What [the limits](docs/limits.md) already say |
| A name, a log or a label from the cluster makes it do something | A language model says something wrong. It can't act, but [never trust it blindly](docs/ask.md) |
| A closed namespace opens during a change | Someone who is cluster admin can switch everything off |
| A secret ends up in a log, a message, a file or a question to a model | |
| A policy that it writes can be avoided | |

For a mistake in Kyverno, KubeArmor, Tetragon, Istio or another tool, please write to that project.

## Which versions get fixes

Only the newest release. [The changelog](CHANGELOG.md) names what was fixed.

## How releases are protected

- Every download is listed in a signed file. [Check yours](docs/install.md#check-the-download).
- The watcher's image is signed too, and the wizard uses it by its exact digest, so a swapped image can't be picked up silently. Checking the signature is a manual step: [the command](docs/watching.md#its-image) is in the watcher docs.
- There's no stored key that could be stolen: GitHub's servers sign for this repository's own workflow.
- Every step that builds them is public, and [explained](docs/code/pipelines.md#releasing-a-version).
