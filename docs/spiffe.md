# SPIFFE

A `tls` block can use short-lived [SPIFFE](https://spiffe.io) X.509 SVIDs
instead of certificate Secrets. The workload gets its identity and the trust
bundles from the SPIFFE Workload API. Nothing is stored in a Secret, and
rotated certificates are used on the next connection with no pod restart.

## Configure

```yaml
tls:
  spiffe:
    socketPath: /spiffe-workload-api/spire-agent.sock
    peerSpiffeIds:
      - spiffe://*/**/ns/kafka/sa/corp-kafka/**
```

| Field | Meaning |
| --- | --- |
| `socketPath` | Absolute path of the Workload API socket inside the pod. |
| `peerSpiffeIds` | The SPIFFE IDs you accept on the other side. At least one entry is required. An empty list never means "any peer". |

`spiffe` cannot be combined with `caCertSecret`, `clientCertSecret`,
`clientKeySecret`, `enabled` or `insecureSkipVerify`.

## Which SPIFFE IDs match

The whole ID must match one entry.

| Pattern part | Matches |
| --- | --- |
| `*` | Any characters inside one path segment. It never matches `/`. |
| `**` | Zero or more whole path segments. It must be a segment on its own. |
| A trailing `/` | Ignored. |
| `*` in the trust domain | Any characters, dots included. `*.internal.tld` also matches `a.b.internal.tld`. |

Every entry needs a literal part after the trust domain, so `spiffe://*/**` is
rejected. Pin the cluster and the service account with literal segments.

A `*` trust domain lets an ID from any trust domain match, federated ones
included, if the Workload API holds a bundle for it. The rest of the entry must
still match.

| Pattern | ID | Match |
| --- | --- | --- |
| `spiffe://*/sa/foo/**/cluster/bar/**` | `spiffe://td/sa/foo/cluster/bar` | yes |
| | `spiffe://td/sa/foo/service/baz/cluster/bar/component/qux` | yes |
| | `spiffe://td/sa/foo/cluster/bars` | no |
| `spiffe://*/sa/*-sub-name` | `spiffe://td/sa/one-sub-name` | yes |
| | `spiffe://td/sa/steve/cluster/two-sub-name` | no |

## Give the pod the Workload API socket

Argo Events does not add the socket to your pods. Add it with `spec.template`
on the EventSource and the Sensor. This example uses the SPIFFE CSI driver.

```yaml
spec:
  template:
    volumes:
      - name: spiffe-workload-api
        csi:
          driver: csi.spiffe.io
          readOnly: true
    container:
      volumeMounts:
        - name: spiffe-workload-api
          mountPath: /spiffe-workload-api
          readOnly: true
```

When a `tls` block sets `spiffe`, the controller mounts no Secret volumes for
it.

### Sensor readiness

A Sensor that sets `spiffe` on a trigger or on its EventBus gets a readiness
probe. The probe calls `/readyz` on the metrics port and fails until each
Workload API socket has delivered a first SVID. The pod is not Ready, and a
rolling update keeps the old pod, until then. Without the probe, a Sensor with
no SVID would look healthy and fail on its first event.

The probe covers the first SVID only. If the agent later stops answering, the
Sensor keeps the last SVID until it expires. EventSources get no probe from this
check.

## Where it works

`peerSpiffeIds` checks the server when Argo Events connects out. It works for
every `tls` block that goes through the shared TLS setup, such as the Kafka and
JetStream EventBus and the HTTP trigger.

On a webhook EventSource, the same field checks the caller. See
[Webhook servers](#webhook-servers).

It does not work yet for the Pulsar event source and trigger. They reject
`spiffe`.

## Webhook servers

A webhook EventSource can require a SPIFFE caller. Set `tls.spiffe` on the
webhook. The server presents its SVID, requires a client certificate, and
refuses a caller whose ID is not in `peerSpiffeIds`.

```yaml
webhook:
  example:
    port: "12000"
    endpoint: /example
    method: POST
    tls:
      spiffe:
        socketPath: /spiffe-workload-api/spire-agent.sock
        peerSpiffeIds:
          - spiffe://*/**/ns/gateway-system/sa/nginx-*
```

On a webhook, `tls` only supports `spiffe`, and `spiffe` cannot be combined
with `serverCertSecret` or `serverKeySecret`.

Webhooks on one port share one server. If any of them sets `tls.spiffe`, all
of them must set the same `socketPath` and `peerSpiffeIds`. A webhook with
different rules is refused and the EventSource fails to start.

The `/health` path is served on the same port, so it needs a valid client
certificate too. A plain HTTP health check from a load balancer or probe will
fail. Use a TCP check, or a check that presents an allowed SPIFFE identity.

When you enable `tls.spiffe` or narrow `peerSpiffeIds` on a webhook, old and
new pods can run behind the same Service during a rolling update. An old pod
keeps its old rules. Until the old pods are gone, a caller that the new rules
exclude can still reach the old ones. Drain or remove the old pods before you
rely on the new rules. Check that the webhook answers on each port. A passing
TCP or health check does not show that every webhook was admitted.

Two webhooks in one EventSource that share a port with different rules are
refused when the EventSource is validated.

If the Workload API is not reachable when the EventSource starts, the
EventSource fails to start. It does not fall back to plain HTTP.

## Example

See `examples/eventbus/kafka-spiffe.yaml` in the repository.

## Requirements

- A SPIFFE Workload API socket reachable from the pod.
- An Argo Events image that includes SPIFFE support, for the controller, the
  EventSource pods and the Sensor pods. An older image ignores `spiffe` and
  connects without a client certificate. An older EventSource image ignores
  `tls` on a webhook and serves plain HTTP.
