# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

"""Iya-Transaction-ID for the install script's /admin-api calls.

In product mode iya-sts's transactions.enforce is on, and an operation the
management API marks is refused with 400 {"error": "transaction_required"}
unless the call carries an Iya-Transaction-ID header. A program makes one per
call:

  1. GET <base>/admin-api once. Each operations[] row has method, path (such as
     /admin-api/roles/add-member), operationId and transaction (null, or
     {"type": "api"}).
  2. Before a call to a marked operation, POST <base>/admin-api/transactions
     {"operation": <operationId>, "type": "api"} with THE SAME access token the
     call will carry: the identifier is bound to that token. Each one is used
     once.
  3. The answer's transactionId goes on the call as Iya-Transaction-ID.

When the index cannot be read, or the create is refused (an iya-sts older than
rcbj/iya-sts#2761 answers a client-credentials token 403
transaction_forbidden), the call is made without the header: under warn or
off it runs. Refused then with transaction_required, the script stops and says
what to do.

The identifier and the transaction's status handle are secrets: nothing here
prints or logs them, and no error message carries them.

This file is the same in every gnap-caep-risc-* repository.
"""

import json

HEADER = "Iya-Transaction-ID"

ADVICE = (
    "iya-sts requires an Iya-Transaction-ID on {what} (transactions.enforce is on), and it would not "
    "create one for this script's token. Run an iya-sts that includes rcbj/iya-sts#2761, which lets a "
    "client-credentials token create a transaction identifier, or set the realm's transactions.enforce "
    "to warn: POST /admin-api/config/set {{\"key\": \"transactions.enforce\", \"value\": \"warn\"}}."
)


class AdminTransactions:
    """Decides, per /admin-api call, whether it needs an Iya-Transaction-ID, and makes one.

    `request(url, method, headers, body)` is the script's HTTP call: it answers
    {"status": int, "body": dict} and may raise (the script's raises on 401 and
    403). `base` is the realm's base URL, without /admin-api.
    """

    def __init__(self, base, request):
        self.base = base.rstrip("/")
        self.request = request
        self._marked = None

    def _load(self, token):
        """The marked operations, by (METHOD, path): read once, with the script's token."""
        if self._marked is not None:
            return self._marked
        marked = {}
        try:
            answer = self.request(f"{self.base}/admin-api", "GET",
                                  {"accept": "application/json", "authorization": f"Bearer {token}"}, None)
            rows = answer["body"].get("operations") if answer.get("status") == 200 else None
            for row in rows if isinstance(rows, list) else []:
                if not isinstance(row, dict):
                    continue
                transaction = row.get("transaction")
                if not isinstance(transaction, dict) or transaction.get("type") != "api":
                    continue
                method, path, operation = row.get("method"), row.get("path"), row.get("operationId")
                if isinstance(method, str) and isinstance(path, str) and isinstance(operation, str):
                    marked[(method.upper(), path)] = operation
        except Exception as err:  # an index that cannot be read leaves every call without the header
            print(f"  the /admin-api index could not be read ({type(err).__name__}); calls go without "
                  "Iya-Transaction-ID")
        self._marked = marked
        return marked

    def operation_of(self, method, path, token):
        """The operationId of a marked operation, or None. path is /admin-api/... (a query is ignored)."""
        return self._load(token).get((method.upper(), path.split("?", 1)[0]))

    def headers_for(self, method, path, token):
        """{HEADER: <a fresh identifier>} for a marked operation, else {}. Never raises."""
        operation = self.operation_of(method, path, token)
        if operation is None:
            return {}
        try:
            answer = self.request(
                f"{self.base}/admin-api/transactions", "POST",
                {"accept": "application/json", "authorization": f"Bearer {token}",
                 "content-type": "application/json"},
                json.dumps({"operation": operation, "type": "api"}),
            )
        except Exception:  # 403 transaction_forbidden on an older iya-sts: call without it
            return {}
        identifier = answer["body"].get("transactionId") if answer.get("status") in (200, 201) else None
        if not isinstance(identifier, str) or not identifier:
            return {}
        return {HEADER: identifier}

    @staticmethod
    def check(answer, method, path):
        """Raises with what to do when a call was refused for want of a transaction identifier."""
        body = answer.get("body") if isinstance(answer, dict) else None
        if isinstance(body, dict) and answer.get("status") == 400 and body.get("error") == "transaction_required":
            raise RuntimeError(ADVICE.format(what=f"{method.upper()} {path.split('?', 1)[0]}"))
        return answer
