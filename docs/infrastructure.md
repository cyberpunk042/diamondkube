[DiamondKube](../README.md#guides) › Your infrastructure

# Your infrastructure

Databases, queues, storage, secrets, monitoring: your apps stand on them. DiamondKube treats these differently from an ordinary app, for two reasons. Many apps depend on one piece, so a mistake there stops all of them. And a piece isn't always in the cluster: the same PostgreSQL can be an ordinary app, or run by an operator, or by a cloud.

You see the list in two places. **Step 2** of the wizard shows what's there. **Step 4** shows who uses each piece, once you choose network limits.

## Three questions for each piece

| Question | Answers |
|---|---|
| **What is it?** | A database, cache, queue, storage or AI model, or a tool for secrets, monitoring, delivery, security, the network or visitors |
| **Where does it run?** | As an ordinary app, run by an operator, or outside the cluster |
| **Who uses it?** | An app's settings say so, or the Secret that it reads, or you |

The rules follow from the answers, not from the product. "App by app" gives you the strictest ones:

| Where it runs | What the rules allow |
|---|---|
| In the cluster | Only the apps that use it get in, only at the port where it serves them |
| In the cluster, run by an operator that we know | The same. Its copies may talk to each other, and the operator may reach the ports it needs |
| Outside the cluster | Nothing, until you click the app that uses it. Then only that app may connect, to that address and port |

With "Separate namespaces" or "Deny by default", apps of the same namespace can still reach each other's databases.

## How it finds them

**In the cluster, by the image.** It knows PostgreSQL, MySQL, MariaDB, MongoDB, SQL Server, Cassandra, ClickHouse, Elasticsearch, OpenSearch and others, Redis, Valkey and Memcached, Kafka, Redpanda, RabbitMQ and NATS, and MinIO. For AI, it knows model servers such as Ollama and vLLM, and vector databases such as Qdrant, Milvus, Weaviate and Chroma. It also finds them in a mirror of your own. [The tools it knows](tools.md) are in the list too.

**Outside, by the address in your apps' settings.** Either a link such as `postgres://…@db.example.com/shop`, or the name that a cloud gives its databases, such as those of Amazon, Azure, Confluent and Neon. [AI services](ai.md) are recognised by their address too, or by the name of the setting that holds their key. The name and password in a link are skipped, and never kept. A service of the type ExternalName counts too.

**Who uses a piece, by three signs:**

1. The app's own definition or its config map mentions the address.
2. The app reads the Secret that the operator made for this database, such as `orders-app`.
3. The app reads the same Secret as the database itself.

## When it can't tell

An address in a Secret stays hidden: DiamondKube [never reads those](limits.md). It only sees which app reads which one, by name. So it shows you the apps that read some Secret, and you pick those that use the piece. Not sure? [Look at the live connections](network.md#app-by-app), or [let your network tell you](learning.md) for some days.

## Operators

An operator is a program that makes the database's pods, connects to them, and replaces them by itself. Rules for a single pod wouldn't last there, and a forgotten port breaks something weeks later, when a copy is lost.

So DiamondKube only closes a database where CI does exactly that with the real thing: it closes everything, takes a copy away, and waits until the operator made a new one.

| Operator | What CI takes away |
|---|---|
| [CloudNativePG](https://cloudnative-pg.io) | A copy of PostgreSQL with its disk. A job copies the data to a new one. Then the first one stops, and the new one takes over |
| [RabbitMQ's cluster operator](https://github.com/rabbitmq/cluster-operator) | One of three nodes, which has to join again |
| [Strimzi](https://strimzi.io) | Kafka's broker. After that the operator makes a topic |

**With any other operator, the namespace stays open** to connections from inside the cluster, and the preview says so. Cloud keys are still protected.

**Strimzi brings network rules of its own.** They're strict between Kafka's parts, so ours leave them alone. But they let everyone in the cluster connect to the ports for clients. Rules only add up, so ours can't close that. Name who may connect in the [`networkPolicyPeers`](https://strimzi.io/docs/operators/latest/configuring.html) of the listener.

**Backups need one more click.** CloudNativePG's databases can send backups to a place outside, or copy data from one. Only the operator's settings say so, and a backup that can't leave fails without anyone noticing. So a namespace with such a database stays open until you allow an address for it, with [Open a connection](network.md#open-a-connection). Allow the right one: DiamondKube can't check it.

## What your diamond says

The facet for the network names the databases that every app can connect to, and those that a service opens outside the cluster.

## What it doesn't do

- It doesn't look inside a database: users, passwords, encryption and backups are up to you.
- In a service mesh, it leaves a namespace with an operator's database unencrypted. We don't work out yet whether the operator can prove who it is.
- MongoDB's `mongodb+srv://` addresses hide the real ones, so it can't show those.
- Without Cilium or an [egress gateway](network.md#an-egress-gateway), rules can't use names. Then a database outside needs its address.
