# PostgreSQL scan history

The dashboard keeps only the latest report in memory unless you opt in to
PostgreSQL. With history enabled, open **Latest scan** to revisit saved
reports after a restart. By default, each scan scope keeps 100 reports.
CLI reports do not write to the database. The database receives
the same JSON exposed by `GET /api/report`, including scan issues, versions,
resource identities, certificate metadata, findings and their evidence.
Historical findings retain the assessment from scan time. There is no
reclassification against the current policy.

If you import [mesh route samples](service-mesh.md), the projected route
findings also enter history. A fresh scan can contain an older sample.
Compare observation times before treating repeated entries as new traffic.
Removing the input file or disabling the collector does not erase
previously saved snapshots. File imports use a separate history key based on
the discovery mode, namespace and Secret scope, and evidence file path.
In Helm all such ConfigMaps mount at the same path. Change `history.scope`
when changing trust boundaries.

Treat these snapshots as sensitive inventory. Restrict HTTP and database
access, protect backups, use encrypted storage and keep bind-parameter
logging disabled. Never supply raw Secrets, keys, bearer tokens or kubeconfig
contents to history. NetworkPolicy depends on your CNI. Dashboard namespace
filters and the database scope are **not access controls**.

## Set up a local database with Helm

The [standard install](operator-guide.md#install-with-helm) needs no database.
To keep history, provision an Opaque Secret named `kubepqc-db` through your
secret manager in the release namespace. Use two different high-entropy values.

| Secret key | Consumer |
| --- | --- |
| `postgres-password` | PostgreSQL bootstrap administrator |
| `password` | Restricted `kubepqc` login for the scanner and the database bootstrap script |

For a new installation, save these settings in `history.yaml`. Keep credentials
out of Helm values, command-line arguments and checked-in manifests.

```yaml
history:
  enabled: true
  existingSecret: kubepqc-db
```

The following example saves reports for all namespaces.

```sh
helm install kubepqc oci://ghcr.io/jasperjumelet/charts/kubepqc --version 0.4.2 -f history.yaml
```

For the repository chart, use `helm install kubepqc ./charts/kubepqc -f history.yaml`
from the repository root instead.

For an [existing release](operator-guide.md#upgrade-or-remove-the-release),
merge the history settings into your values file and upgrade the release.

The chart adds a PostgreSQL 17 StatefulSet and headless Service on port
5432, an initialization ConfigMap and a 5 GiB ReadWriteOnce claim.
The StatefulSet and Service default to `<release>-postgres`, here `kubepqc-postgres`
(`kubepqc-kubepqc-postgres` for chart 0.2.0). By default,
an ingress NetworkPolicy allows only this release's scanner pods.
The [official PostgreSQL image](https://hub.docker.com/_/postgres) runs
as the Alpine postgres user (UID/GID 70), with a read-only root filesystem.
Use a StorageClass that supports `fsGroup` and allows this user to create
the data subdirectory. A different image must support the same UID,
entrypoint, PostgreSQL major version and directory layout.

The application uses a non-superuser role. It needs `CONNECT` on the database
and `USAGE, CREATE` on its schema to create and own its table and index.
The scanner does not need Secret API permissions to receive its credentials.
However, its optional TLS Secret inventory permission can read all Secrets
in the selected namespace(s), including bootstrap credentials. Disable
`scanner.includeSecrets` or restrict inspection to a separate namespace
when this is unacceptable.

The bundled profile uses SCRAM authentication over a **plaintext** in-cluster
connection. It has no high availability, TLS, backups or automatic password
rotation. Use it only on an isolated network with appropriate protections.
For sensitive environments, use a managed external instance with verified TLS.

## Use an existing database

Provide a Secret with the key `url` containing a PostgreSQL connection URL,
including the application username, percent-encoded password, database and
`sslmode=verify-full`. Use `sslrootcert=system` when the service certificate
chains to a system root trusted by the scanner image. A custom root must
be accessible to the scanner at the path specified by `sslrootcert`. Scanner
TLS probe roots are independent of database trust.

```yaml
history:
  enabled: true
  external: true
  existingSecret: kubepqc-managed-db
  scope: eu-west-staging/cluster-01
  limit: 288
```

No database resources are created in this mode. Give the login a dedicated
database or a schema with a safe search path. Do not share a writable schema
with untrusted users. Use a distinct `scope` per cluster and installation,
especially with identical release names. A namespace-specific scanner cannot
retrieve a previous cluster-wide report through the history API because the
scanner namespace is part of every database query. Disabling Secret inventory
and choosing a list of Secret namespaces also use separate history scopes.
Order within a namespace list has no effect. Going back to the same selection
resumes that history. Older snapshots from before this separation remain in
the original unrestricted scope, even when Secret discovery was disabled at
the time. A change to underlying RBAC alone does not hide old reports.
Rotate the history scope or isolate the database when changing tenants.
Retention applies independently per scope. Retire obsolete scopes according
to your data retention policy.

## Operation

The chart sets environment variables for the serving process. Outside Helm,
provide a complete profile or leave these unset.

| Variable | Meaning |
| --- | --- |
| `KUBEPQC_DATABASE_URL` | External PostgreSQL URL with verified TLS, mutually exclusive with the bundled profile |
| `KUBEPQC_POSTGRES_HOST` | Bundled Service name on port 5432, database and user `kubepqc` |
| `KUBEPQC_POSTGRES_PASSWORD` | Bundled application password from the Secret |
| `KUBEPQC_HISTORY_SCOPE` | Required scope, at most 256 bytes. Helm defaults to release namespace/name. |
| `KUBEPQC_HISTORY_LIMIT` | Report count per scope and namespace, default 100, range 1–10,000 |

At startup the application creates `kubepqc_scans` and its scope index if
absent, under a transactional advisory lock. If the schema or connection
cannot be initialized, startup fails instead of silently disabling history.
For bundled PostgreSQL, a non-root init container waits for the database
before starting the scanner. It runs up to 60 passwordless `pg_isready`
checks per attempt. Kubernetes retries the init container on timeout.
The scanner still authenticates and verifies schema access on startup.
After startup, `/healthz` checks liveness and `/readyz` requires a completed
scan and a reachable database when configured.

Each successful write inserts one immutable report and prunes older rows in
the same transaction. Retention uses insertion order and applies only to
that scope. Reducing the limit takes effect on its next successful write.
Disused scopes, backups and PVCs require a separate retention policy. The
limit is a count, not a byte quota. Reports over 32 MiB cannot be archived.
Size storage for the number of reports multiplied by typical report size,
plus indexes, WAL and maintenance headroom. At five minutes between scans,
288 reports span roughly one day plus scan time. Run one scanner replica
per scope to avoid duplicate scans.

| Endpoint | Result |
| --- | --- |
| `GET /api/report` | Latest in-memory scan |
| `GET /api/history` | `enabled`, `healthy` and up to 100 newest metadata entries, newest first |
| `GET /api/history/{id}` | Original report JSON by positive numeric ID. Missing, out-of-scope and pruned entries return 404. |
| `GET /metrics` | `kubepqc_history_write_success` is 1 or 0 for the latest scan when storage is enabled |

Failed writes leave the previous transaction intact. The newest scan remains
in memory, history shows degraded health and later scans attempt a new write.
There is no durable retry queue. A successful ping alone cannot demonstrate
that the last write succeeded. Alert on write failures, free disk space and
stale scans.

The PostgreSQL image runs initialization scripts only on an empty data
directory. A Secret edit alone cannot change database passwords. Rotate the
role passwords in PostgreSQL and update the Secret through your secret manager,
then restart consumers to reload environment variables. Protect the original
credentials and take a tested backup before changing versions or storage.
StatefulSet claims remain by default after uninstall. Reuse the original
release name, namespace, StatefulSet name and credentials to reconnect to a
retained claim. The claim name follows `data-<statefulset-name>-0`.
Before [upgrading from 0.2.0](operator-guide.md#upgrade-or-remove-the-release)
or reinstalling over an older claim, preserve the old naming settings.
Do not perform PostgreSQL major upgrades by changing only the image tag.

## Test against an isolated database

The normal Go tests require no database. For integration testing, use a
disposable database with the same permissions as above. Set either
`KUBEPQC_TEST_DATABASE_URL` for verified TLS or
`KUBEPQC_TEST_POSTGRES_PASSWORD` for `kubepqc` on `127.0.0.1:5432`.
Keep credentials out of terminal history.

```sh
go test -count=1 -tags=integration -run '^TestPostgres$' -v ./internal/history
```

This test checks persistence after reconnect, scoped IDs, null scores,
concurrent retention, failed inserts and exact report retrieval. It skips
when no test credentials are present. It leaves test rows under a unique
scope in the disposable database.
