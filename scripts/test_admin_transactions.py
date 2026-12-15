# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

"""The install script's Iya-Transaction-ID, against a stubbed HTTP layer (no iya-sts).

    python3 scripts/test_admin_transactions.py

The library's own suite runs this file (see CLAUDE.md). This file is the same in
every gnap-caep-risc-* repository.
"""

import io
import json
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import configure_iya_sts  # noqa: E402
from admin_transactions import HEADER, AdminTransactions  # noqa: E402

BASE = "https://idp.example/realm/demo"
INDEX = {
    "operations": [
        {"method": "POST", "path": "/admin-api/roles/add-member", "operationId": "roles-add-member",
         "transaction": {"type": "api"}},
        {"method": "POST", "path": "/admin-api/users/set-password", "operationId": "users-set-password",
         "transaction": {"type": "api"}},
        {"method": "POST", "path": "/admin-api/applications/create", "operationId": "applications-create",
         "transaction": None},
        {"method": "GET", "path": "/admin-api/users", "operationId": "users-get", "transaction": None},
    ]
}


class Stub:
    """Answers like iya-sts's /admin-api and records every request.

    create: "ok" issues identifiers, "forbidden" raises as the script's _json does on a 403,
    enforce: whether a marked call without a valid identifier is refused transaction_required.
    """

    def __init__(self, create="ok", enforce=True, index=True):
        self.create = create
        self.enforce = enforce
        self.index = index
        self.calls = []
        self.issued = []
        self.used = set()
        self.bound = {}

    def __call__(self, url, method, headers, body):
        path = url[len(BASE):]
        self.calls.append({"path": path, "method": method, "headers": dict(headers or {}), "body": body})
        token = (headers or {}).get("authorization", "")
        if path == "/admin-api" and method == "GET":
            if not self.index:
                raise RuntimeError("GET /admin-api answered 403")
            return {"status": 200, "body": INDEX}
        if path == "/admin-api/transactions":
            if self.create == "forbidden":
                raise RuntimeError("POST /admin-api/transactions answered 403: {\"error\": \"transaction_forbidden\"}")
            identifier = f"txn-{len(self.issued) + 1}"
            self.issued.append(identifier)
            self.bound[identifier] = (token, json.loads(body)["operation"])
            return {"status": 201, "body": {"transactionId": identifier, "statusHandle": "handle-secret"}}
        marked = {row["path"]: row["operationId"] for row in INDEX["operations"] if row["transaction"]}
        bare = path.split("?", 1)[0]
        if bare in marked and self.enforce:
            given = (headers or {}).get(HEADER)
            ok = given in self.bound and given not in self.used and self.bound[given] == (token, marked[bare])
            if not ok:
                return {"status": 400, "body": {"error": "transaction_required"}}
            self.used.add(given)
        return {"status": 200, "body": {"ok": True}}

    def sent(self, path):
        return [call for call in self.calls if call["path"].split("?", 1)[0] == path]


def make(stub, token="tok-main"):
    return configure_iya_sts.make_api(BASE, token, lambda: "tok-security", request=stub)


class TransactionIdTests(unittest.TestCase):
    def test_a_marked_call_carries_a_fresh_identifier_and_an_unmarked_one_none(self):
        stub = Stub()
        api = make(stub)
        with redirect_stdout(io.StringIO()):
            api("/applications/create", {"name": "x"})
            first = api("/roles/add-member", {"role": "SSF_READ", "member": "x"})
            second = api("/roles/add-member", {"role": "SSF_MANAGE", "member": "x"})
            api("/users?user=tu", None, "GET")
        self.assertTrue(first["body"]["ok"])
        self.assertTrue(second["body"]["ok"])
        unmarked = stub.sent("/admin-api/applications/create") + stub.sent("/admin-api/users")
        self.assertTrue(all(HEADER not in call["headers"] for call in unmarked))
        marked = [call["headers"][HEADER] for call in stub.sent("/admin-api/roles/add-member")]
        self.assertEqual(marked, ["txn-1", "txn-2"])
        self.assertEqual(len(stub.sent("/admin-api")), 1, "the index is read once")
        creates = stub.sent("/admin-api/transactions")
        self.assertEqual([json.loads(call["body"]) for call in creates],
                         [{"operation": "roles-add-member", "type": "api"}] * 2)

    def test_the_identifier_is_made_with_the_token_that_makes_the_call(self):
        stub = Stub()
        api = make(stub)
        with redirect_stdout(io.StringIO()):
            api("/users/set-password", {"user": "tu", "password": "p", "passwordConfirm": "p"}, security=True)
        create = stub.sent("/admin-api/transactions")[0]
        call = stub.sent("/admin-api/users/set-password")[0]
        self.assertEqual(create["headers"]["authorization"], call["headers"]["authorization"])
        self.assertEqual(call["headers"]["authorization"], "Bearer tok-security")

    def test_a_refused_create_falls_back_to_a_call_without_the_header(self):
        stub = Stub(create="forbidden", enforce=False)
        api = make(stub)
        with redirect_stdout(io.StringIO()):
            answer = api("/roles/add-member", {"role": "SSF_READ", "member": "x"})
        self.assertTrue(answer["body"]["ok"])
        self.assertNotIn(HEADER, stub.sent("/admin-api/roles/add-member")[0]["headers"])

    def test_an_unreadable_index_falls_back_to_a_call_without_the_header(self):
        stub = Stub(index=False, enforce=False)
        api = make(stub)
        with redirect_stdout(io.StringIO()):
            answer = api("/roles/add-member", {"role": "SSF_READ", "member": "x"})
        self.assertTrue(answer["body"]["ok"])
        self.assertEqual(stub.sent("/admin-api/transactions"), [])
        self.assertNotIn(HEADER, stub.sent("/admin-api/roles/add-member")[0]["headers"])

    def test_transaction_required_after_the_fallback_says_what_to_do(self):
        stub = Stub(create="forbidden", enforce=True)
        api = make(stub)
        printed = io.StringIO()
        with redirect_stdout(printed), self.assertRaises(RuntimeError) as raised:
            api("/roles/add-member", {"role": "SSF_READ", "member": "x"})
        message = str(raised.exception)
        self.assertIn("rcbj/iya-sts#2761", message)
        self.assertIn("transactions.enforce", message)
        self.assertIn("warn", message)

    def test_the_identifier_is_never_printed(self):
        stub = Stub()
        api = make(stub)
        printed = io.StringIO()
        with redirect_stdout(printed):
            api("/roles/add-member", {"role": "SSF_READ", "member": "x"})
        self.assertNotIn("txn-1", printed.getvalue())
        self.assertNotIn("handle-secret", printed.getvalue())

    def test_the_operation_lookup_ignores_a_query_and_the_method_case(self):
        stub = Stub()
        transactions = AdminTransactions(BASE, stub)
        self.assertEqual(transactions.operation_of("post", "/admin-api/roles/add-member?x=1", "t"), "roles-add-member")
        self.assertIsNone(transactions.operation_of("GET", "/admin-api/roles/add-member", "t"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
