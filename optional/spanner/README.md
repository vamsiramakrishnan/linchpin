# Optional service paths with Spanner Graph

Keep ordinary symbol references, artifact lookups, test history and search in their existing indexes. Consider this extension only if repeated service path queries exceed the agreed latency or cost budget for indexed lookups. Compare both plans on the same approved snapshots. The graph maps two relational tables. It stores no transitive closure.

[Spanner Graph](https://docs.cloud.google.com/spanner/docs/graph/create-update-drop-schema) requires Spanner Enterprise or Enterprise Plus. This managed service falls outside a strictly self-hosted deployment. The default CLI has no dependency on it. This directory supplies executable GoogleSQL and a local integration test. A customer deploying it must supply a trusted publisher and a query service.

## Try the query locally

Use a disposable [Spanner emulator](https://docs.cloud.google.com/spanner/docs/emulator). Start it in one terminal and run the test from the repository root in another.

```sh
gcloud emulators spanner start
```

```sh
python optional/spanner/smoke.py
```

The test uses only Python's standard library and loopback port 9020. It creates a fresh in-memory instance, applies [schema.sql](schema.sql), inserts synthetic observations and executes [path.sql](path.sql). Stop the emulator to discard the instance. All six tests passed on emulator 1.5.59. They cover ordered evidence, conflicting scopes, revision isolation and shortest-path selection, the four-hop cutoff, dependency direction and an invalid observation type. Production IAM, query cost and latency require separate validation.

## Publication contract

1. The publisher selects an approved reader group and a single immutable view with one deployment per service, a fixed time window and validated [runtime observations](../../docs/runtime.md). Regenerate the group identifier on entitlement changes. Each member must be permitted to read **every** service, relationship and proof in that group. Otherwise omit this projection.
2. Use opaque scope and view digests for `ScopeId` and `ViewId`. Keep exact canonical service IDs, including environment and namespace. Reject oversized IDs or conflicting deployments and mark the projection unavailable. Never truncate an ID.
3. Insert one node per service. For each consumer, provider and observation kind, select one verified direct witness deterministically, for example the lowest proof digest. Retain the underlying evidence in its protected store. A message consumer depends on its publisher. A client depends on its RPC server. An inferred name, contract declaration or text hit cannot enter this table. The database checks the allowed kinds. The publisher verifies the underlying evidence.
4. Validate the finished rows against the selected manifest before exposing that view in the existing catalog. Keep its coverage and gaps. Publish by switching a catalog pointer atomically. Never edit published rows. A failed load stays invisible. Retire old rows after their last permitted read.

## Read contract

Resolve credentials and view eligibility **before** querying. Only the query service may access these tables. Bind all four parameters as strings. The service supplies `@scope_id` and `@view_id` from its authorization decision and the pinned catalog. The caller selects `@consumer_id` and `@provider_id` within that scope. Require distinct endpoints. Composite keys prevent crossing scopes or views mid-path. They cannot authorize a caller. Recheck access on proof retrieval.

Apply a request deadline. Return one directed path of one to four hops with parallel arrays of ordered services, observation kinds and proof IDs. [ANY SHORTEST](https://docs.cloud.google.com/spanner/docs/reference/standard-sql/graph-patterns) may break equal-length ties arbitrarily. A path can combine separate transactions. An empty result means no observed path within the selected bound and window. Preserve partial coverage on timeout, missing data or sampling uncertainty. Use compiler evidence separately to resolve source symbols.
