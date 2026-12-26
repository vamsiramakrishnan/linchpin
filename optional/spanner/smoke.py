"""Run the optional path example against a disposable local Spanner emulator."""

import json
import secrets
import unittest
from http.client import HTTPConnection
from pathlib import Path

ROOT = Path(__file__).parent
PROJECT = "projects/local-linchpin"
QUERY = (ROOT / "path.sql").read_text()
SHOP, PRICE, TAX, LEDGER, AUDIT, EXPORT = CHAIN = [
    f"service:demo/store/{name}" for name in ("shop", "pricing", "tax", "ledger", "audit", "export")
]
COLUMNS = "ScopeId ViewId ConsumerId ProviderId Kind ProofId"


def post(resource, **body):
    conn = HTTPConnection("127.0.0.1", 9020, timeout=10)
    try:
        conn.request("POST", "/v1/" + resource, json.dumps(body), {"Content-Type": "application/json"})
        response = conn.getresponse()
        result = json.load(response)
        if response.status != 200 or "error" in result:
            raise RuntimeError(result)
        return result
    finally:
        conn.close()


def setup():
    instance_id = "paths-" + secrets.token_hex(4)
    parent = PROJECT + "/instances"
    post(
        parent,
        instanceId=instance_id,
        instance={"config": PROJECT + "/instanceConfigs/emulator-config", "nodeCount": 1},
    )
    parent += f"/{instance_id}/databases"
    ddl = (ROOT / "schema.sql").read_text().split(";")
    statements = [s.strip() for s in ddl if s.strip()]
    post(parent, createStatement="CREATE DATABASE demo", extraStatements=statements)
    return post(parent + "/demo/sessions")["name"]


def insert(session, table, columns, values):
    row = {"table": table, "columns": columns.split(), "values": values}
    post(session + ":commit", singleUseTransaction={"readWrite": {}}, mutations=[{"insert": row}])


class ServicePaths(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.session = setup()
        scopes = [("a", "base"), ("b", "base"), ("a", "head")]
        nodes = [[s, v, name] for s, v in scopes for name in CHAIN]
        insert(cls.session, "ServiceNode", "ScopeId ViewId ServiceId", nodes)
        # Conflicting paths use identical service IDs in different views and scopes.
        edges = [
            ["a", "base", SHOP, PRICE, "observed_event", "published"],
            ["a", "base", PRICE, TAX, "observed_rpc", "requested"],
            ["a", "base", TAX, LEDGER, "observed_rpc", "posted"],
            ["a", "base", LEDGER, AUDIT, "observed_rpc", "recorded"],
            ["a", "base", AUDIT, EXPORT, "observed_rpc", "exported"],
            ["b", "base", SHOP, TAX, "observed_rpc", "private"],
            ["a", "head", SHOP, TAX, "observed_rpc", "future"],
            ["a", "head", SHOP, PRICE, "observed_event", "longer"],
            ["a", "head", PRICE, TAX, "observed_rpc", "indirect"],
        ]
        insert(cls.session, "ServiceObservation", COLUMNS, edges)

    def paths(self, scope="a", view="base", src=SHOP, dst=TAX):
        params = {"scope_id": scope, "view_id": view, "consumer_id": src, "provider_id": dst}
        return post(self.session + ":executeSql", sql=QUERY, params=params).get("rows", [])

    def test_proof_order(self):
        expected = [[SHOP, PRICE, TAX], ["observed_event", "observed_rpc"], ["published", "requested"]]
        self.assertEqual(self.paths(), [expected])

    def test_scope_isolation(self):
        self.assertEqual(self.paths("b"), [[[SHOP, TAX], ["observed_rpc"], ["private"]]])
        self.assertEqual(self.paths("b", "head"), [])

    def test_version_and_shortest_path(self):
        self.assertEqual(self.paths(view="head"), [[[SHOP, TAX], ["observed_rpc"], ["future"]]])

    def test_hop_bound(self):
        self.assertEqual(self.paths(dst=AUDIT)[0][0], CHAIN[:5])
        self.assertEqual(self.paths(dst=EXPORT), [])

    def test_direction(self):
        self.assertEqual(self.paths(src=TAX, dst=SHOP), [])

    def test_unsupported_kind(self):
        edge = ["a", "base", SHOP, TAX, "text_match", "guess"]
        # The emulator REST gateway can discard gRPC constraint error details.
        with self.assertRaises(RuntimeError):
            insert(self.session, "ServiceObservation", COLUMNS, [edge])
        self.assertEqual(self.paths()[0][0], [SHOP, PRICE, TAX])


if __name__ == "__main__":
    unittest.main(verbosity=2)
