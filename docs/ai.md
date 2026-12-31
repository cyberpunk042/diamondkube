[DiamondKube](../README.md#guides) › AI apps and agents

# AI apps and agents

An ordinary app only does what its makers wrote. An agent also does what a text tells it to, and that text can come from a stranger: a web page, a ticket, a mail. No rule can tell a good text from a bad one. So DiamondKube doesn't look at texts. It looks at what your AI *could* do, and helps you to make that less.

Open **Ask**, and pick **What could your AI do?** It works this out from your cluster. No AI is involved, and nothing leaves your computer.

![An agent that can get at a secret, open any website and send anything anywhere. Below it, a model server without a login](images/ai.png)

## Three things that are dangerous together

| | What counts |
|---|---|
| **1. Something private** | Secrets that it gets, databases and storage that it uses, dangerous rights in Kubernetes, and a cloud's credentials |
| **2. A stranger's text** | People outside the cluster can reach it, or it can open any website |
| **3. A way out** | It can connect to anything outside the cluster |

With all three, a stranger's text could make the agent send your data away. **Take away one, and that trick leads nowhere.** The way out is usually the easiest: choose "Deny by default" or "App by app" in the wizard, and allow only the AI service.

Once only some addresses are open, the page says so but gives no warning. Judge those yourself: the AI service gets the conversation anyway, but a mail service or a shared folder is a way out too.

## What it recognises

| Kind | Such as |
|---|---|
| **Model server** | Ollama, vLLM, llama.cpp, SGLang, LocalAI, Text Generation Inference, KServe, Ray |
| **AI gateway** | LiteLLM, agentgateway |
| **Agent** | kagent, OpenHands, OpenClaw |
| **Tools for agents** | MCP servers, also those of ToolHive |
| **Code from an agent** | Anything that [Agent Sandbox](https://agent-sandbox.sigs.k8s.io) starts |
| **Workbench** | n8n, Langflow, Flowise, Dify, Jupyter |
| **Uses AI** | Any app with the key or the address of an AI service in its settings, or that connects to a model here |

It goes by images, by what installed an app, and by the names of its settings. It never reads the keys. An agent of your own is only recognised by the AI that it uses.

Model servers, vector databases and AI services outside the cluster are also in [your infrastructure](infrastructure.md), so step 4 of the wizard can open the connections to them.

## Model servers without a login

Most model servers let in whoever can connect to them:

- **Ollama** has no login for its own API. Whoever can connect can also add and delete models.
- **vLLM** has a key, but it only covers some of its addresses.
- **llama.cpp** asks for a key only if you gave it one.
- **Ray** runs any code that you send it. A login is the default since version 2.61, but KubeRay switches it off unless you ask for one.

DiamondKube says how many apps can connect to one, and how many use it. The network rules can close that gap. They matter more here than a key.

## Code that agents wrote

Some agents write programs and run them. Nobody read that code before. In an ordinary container, a hole in the kernel of the node is enough to break out. [gVisor](https://gvisor.dev) and [Kata Containers](https://katacontainers.io) put a second wall around it.

Agent Sandbox starts such code, but it doesn't insist on that wall: without a `runtimeClassName`, a "sandbox" is an ordinary container. If Agent Sandbox runs in your cluster, step 3 of the wizard asks **Where may code from AI agents run?** Choose **Only in a sandbox**, and a pod from Agent Sandbox can only start with both of these:

```yaml
runtimeClassName: gvisor             # one of the sandboxes on your nodes
automountServiceAccountToken: false  # no Kubernetes credentials
```

DiamondKube finds your sandboxes by what a RuntimeClass really starts, and not by its name. It installs none: how to do that depends on your nodes. The rule is previewed, tested and undone like the others, and [the second lock](production.md#the-second-lock) covers it.

Other places where agents run code have no rule yet, such as the workers of kagent.

## What it can't see

- Which mails, tickets or documents an agent reads. It says so in the second column.
- What an agent may do with a tool, such as deleting files in your Git account.
- Whether a model or its answers are any good.

More is in [the limits](limits.md#ask-and-permissions).
