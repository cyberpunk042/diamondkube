#!/usr/bin/env bash
# Runs a real PostgreSQL, RabbitMQ and Kafka, each by its operator, and an ordinary Redis. For tests: small, and
# with public passwords.
set -euo pipefail
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
get() { # GitHub sometimes answers 503
  curl -fsSL --retry 6 --retry-delay 5 -o "$tmp/$1" "https://github.com/$2"
  echo "$3  $tmp/$1" | sha256sum -c - >/dev/null
}
get cnpg cloudnative-pg/cloudnative-pg/releases/download/v1.31.0/cnpg-1.31.0.yaml 8c21ba315125dc9b32f7c7e91dd25afd417b13865d5d4b1fd924b3387a404520
get rabbit rabbitmq/cluster-operator/releases/download/v2.23.3/cluster-operator.yml 3ccd8a7c8a7f319ff21c444f3599829242f3cc1c18ae2dedea170cfcefeb8681
get strimzi strimzi/strimzi-kafka-operator/releases/download/1.4.0/strimzi-cluster-operator-1.4.0.yaml 2d711caa09f0f61a079ecfbdca4389afe9fa68bce07794d1b92ff12781dea370
# RabbitMQ's operator gets its certificate from cert-manager.
helm install cert-manager cert-manager --repo https://charts.jetstack.io --version v1.22.0 -n cert-manager --create-namespace --set crds.enabled=true --wait --timeout 5m
kubectl create namespace events
kubectl create namespace data
kubectl apply --server-side -f "$tmp/cnpg" -f "$tmp/rabbit"
sed 's/namespace: myproject/namespace: events/' "$tmp/strimzi" | kubectl apply --server-side -n events -f -
kubectl rollout status -n cnpg-system deployment/cnpg-controller-manager --timeout=5m
kubectl rollout status -n rabbitmq-system deployment/rabbitmq-cluster-operator --timeout=5m
kubectl rollout status -n events deployment/strimzi-cluster-operator --timeout=5m

client() { # name, namespace, environment
  cat <<Y
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: $1, namespace: $2}
spec:
  selector: {matchLabels: {app: $1}}
  template:
    metadata: {labels: {app: $1}}
    spec:
      terminationGracePeriodSeconds: 0
      containers: [{name: c, image: "docker.io/rancher/mirrored-library-busybox:1.38.0", command: [sleep, "1000000"], env: [$3]}]
Y
}
from() { echo "{name: DB, valueFrom: {secretKeyRef: {name: $1, key: $2}}}"; }
{
  cat <<'Y'
apiVersion: postgresql.cnpg.io/v1
kind: Cluster
metadata: {name: orders, namespace: data}
spec: {instances: 2, storage: {size: 1Gi}}
---
apiVersion: rabbitmq.com/v1beta1
kind: RabbitmqCluster
metadata: {name: bus, namespace: data}
spec: {replicas: 3, resources: {requests: {cpu: 100m, memory: 512Mi}, limits: {cpu: "2", memory: 1Gi}}, persistence: {storage: 1Gi}}
---
apiVersion: kafka.strimzi.io/v1
kind: KafkaNodePool
metadata: {name: both, namespace: events, labels: {strimzi.io/cluster: stream}}
spec: {replicas: 1, roles: [controller, broker], storage: {type: ephemeral}}
---
apiVersion: kafka.strimzi.io/v1
kind: Kafka
metadata: {name: stream, namespace: events}
spec:
  kafka:
    listeners: [{name: plain, port: 9092, type: internal, tls: false}]
    config: {offsets.topic.replication.factor: 1, transaction.state.log.replication.factor: 1, transaction.state.log.min.isr: 1}
  entityOperator: {topicOperator: {}}
---
apiVersion: v1
kind: Secret
metadata: {name: cache-login, namespace: data}
stringData: {host: cache, password: only-for-tests}
---
apiVersion: v1
kind: Service
metadata: {name: cache, namespace: data}
spec: {selector: {app: cache}, ports: [{port: 6379}]}
---
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: cache, namespace: data}
spec:
  serviceName: cache
  selector: {matchLabels: {app: cache}}
  template:
    metadata: {labels: {app: cache}}
    spec:
      containers:
        - name: redis
          image: docker.io/library/redis:8.4.0-alpine
          args: [--requirepass, $(PASSWORD)]
          env: [{name: PASSWORD, valueFrom: {secretKeyRef: {name: cache-login, key: password}}}]
Y
  client web data "$(from orders-app host)"
  client mail data "$(from bus-default-user host)"
  client cart data "$(from cache-login host)"
  client stranger data "{name: NOBODY, value: x}"
  client feeder data "{name: BROKERS, value: 'stream-kafka-bootstrap.events:9092'}, {name: WAREHOUSE, value: 'postgres://u:p@192.0.2.10/w'}"
} >"$tmp/apps"
for try in $(seq 30); do kubectl apply -f "$tmp/apps" && break; [ "$try" -lt 30 ]; sleep 4; done # an operator that just started may not answer yet
kubectl wait -n data cluster.postgresql.cnpg.io/orders --for=jsonpath='{.status.readyInstances}'=2 --timeout=8m
kubectl wait -n data rabbitmqcluster/bus --for=condition=AllReplicasReady --timeout=8m
kubectl wait -n events kafka/stream --for=condition=Ready --timeout=8m
kubectl rollout status -n data statefulset/cache --timeout=3m
for a in web mail cart stranger feeder; do kubectl rollout status -n data "deployment/$a" --timeout=2m; done
