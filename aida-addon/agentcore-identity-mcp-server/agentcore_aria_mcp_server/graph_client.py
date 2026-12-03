"""Thin boto3 wrapper for the ARIA-gv Neptune Analytics graph.

Handles graph-id discovery, a read-only query guard, and execution of
openCypher queries via the neptune-graph data plane (`execute_query`).
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from botocore.exceptions import ConnectionError as BotoConnectionError
from botocore.exceptions import ReadTimeoutError

logger = logging.getLogger(__name__)

# Server-side limit for one openCypher query (ExecuteQuery queryTimeoutMilliseconds), overridable
# with ARIA_QUERY_TIMEOUT_MS. Neptune cancels a query that runs longer and returns
# UnprocessableException with reason QUERY_TIMEOUT. The default matches botocore's 60 s read
# timeout that used to end slow queries on the client side.
DEFAULT_QUERY_TIMEOUT_MS = 60_000
# The client waits this much longer than the server-side limit, so a slow query ends with
# Neptune's QUERY_TIMEOUT error, not a client read timeout.
_READ_TIMEOUT_MARGIN_S = 10
_CONNECT_TIMEOUT_S = 10
# ExecuteQuery attempts. A retry happens only when the query cannot have run: Neptune throttled
# the request, or the connection never opened. A read timeout or a server error is not retried,
# since the query may still be running on the graph. botocore's own retries are off (one
# attempt), because its standard mode retries read timeouts and 5xx responses.
_MAX_ATTEMPTS = 3
_RETRY_BASE_DELAY_S = 0.5
_RETRYABLE_ERROR_CODES = frozenset({"ThrottlingException"})


def _query_timeout_ms() -> int:
    """ARIA_QUERY_TIMEOUT_MS as a positive int, or DEFAULT_QUERY_TIMEOUT_MS."""
    try:
        value = int(os.environ.get("ARIA_QUERY_TIMEOUT_MS", ""))
    except ValueError:
        return DEFAULT_QUERY_TIMEOUT_MS
    return value if value > 0 else DEFAULT_QUERY_TIMEOUT_MS


class GraphError(Exception):
    """Raised for anything that stops a query from succeeding."""


class ReadOnlyViolation(GraphError):
    """Raised when a query contains a mutating openCypher clause."""


# openCypher / Neptune clauses that mutate the graph. Matched as whole words,
# case-insensitively. This server is strictly read-only.
_MUTATING_CLAUSES = (
    "CREATE",
    "MERGE",
    "SET",
    "DELETE",
    "REMOVE",
    "DETACH",
    "DROP",
    "LOAD",
)
_MUTATING_RE = re.compile(
    r"\b(" + "|".join(_MUTATING_CLAUSES) + r")\b", re.IGNORECASE
)
# Neptune management procedures that reset/mutate state.
_FORBIDDEN_CALL_RE = re.compile(r"neptune\.(reset|load)", re.IGNORECASE)


def assert_read_only(query: str) -> None:
    """Reject queries that contain mutating clauses.

    Raises ReadOnlyViolation if the query would change the graph.
    """
    clause = _MUTATING_RE.search(query)
    if clause:
        raise ReadOnlyViolation(
            f"Refusing to run a query containing the mutating clause "
            f"'{clause.group(1).upper()}'. This server only runs read-only "
            f"(MATCH / RETURN) queries."
        )
    if _FORBIDDEN_CALL_RE.search(query):
        raise ReadOnlyViolation(
            "Refusing to run a Neptune management procedure that mutates graph state."
        )


class AriaGraphClient:
    """Lazily-initialised client for the ARIA-gv Neptune Analytics graph."""

    def __init__(
        self,
        graph_id: str | None = None,
        region: str | None = None,
        profile: str | None = None,
    ) -> None:
        self._graph_id = graph_id or os.environ.get("ARIA_GRAPH_ID") or None
        self._region = region or os.environ.get("AWS_REGION") or os.environ.get(
            "AWS_DEFAULT_REGION"
        )
        self._profile = profile or os.environ.get("AWS_PROFILE")
        self._query_timeout_ms = _query_timeout_ms()
        self._client = None

    # -- boto3 plumbing -------------------------------------------------

    @property
    def client(self):
        if self._client is None:
            session = boto3.Session(
                profile_name=self._profile, region_name=self._region
            )
            self._client = session.client(
                "neptune-graph",
                config=Config(
                    retries={"total_max_attempts": 1, "mode": "standard"},
                    connect_timeout=_CONNECT_TIMEOUT_S,
                    read_timeout=self._query_timeout_ms / 1000 + _READ_TIMEOUT_MARGIN_S,
                ),
            )
        return self._client

    def warm(self) -> None:
        """Create the boto3 client, and with it resolve credentials, before the first query.

        Runs at server start so the first tool call doesn't have to wait for it. It never raises: a
        server without credentials or a region still starts, and the first query reports the problem.
        """
        try:
            self.client  # noqa: B018 - the property creates and caches the client
        except Exception as exc:  # noqa: BLE001 - start-up must not fail here
            logger.warning("Could not create the neptune-graph client at start-up: %s", exc)

    def _execute_query(self, kwargs: dict[str, Any]) -> dict[str, Any]:
        """Call ExecuteQuery, retrying only when the query cannot have run.

        A ThrottlingException means Neptune rejected the request, and a botocore ConnectionError
        (EndpointConnectionError, ConnectTimeoutError, ProxyConnectionError) means it was never
        sent. Both are retried with exponential backoff, up to _MAX_ATTEMPTS. Everything else,
        including a read timeout, is raised at once.
        """
        for attempt in range(1, _MAX_ATTEMPTS + 1):
            try:
                return self.client.execute_query(**kwargs)
            except ClientError as exc:
                code = exc.response.get("Error", {}).get("Code", "")
                if code not in _RETRYABLE_ERROR_CODES or attempt == _MAX_ATTEMPTS:
                    raise
            except BotoConnectionError:
                if attempt == _MAX_ATTEMPTS:
                    raise
            time.sleep(_RETRY_BASE_DELAY_S * 2 ** (attempt - 1))
        raise AssertionError("unreachable")  # pragma: no cover

    def resolve_graph_id(self) -> str:
        """Return the configured graph id, discovering it if not set.

        Discovery prefers a graph whose name looks like the ARIA graph
        (contains 'aria' or 'identitycenter'); if there is exactly one graph in
        the account/region, that one is used.
        """
        if self._graph_id:
            return self._graph_id

        try:
            graphs = self._list_graphs()
        except (ClientError, BotoCoreError) as exc:
            raise GraphError(
                f"Could not list Neptune Analytics graphs to discover the graph id: {exc}. "
                f"Set ARIA_GRAPH_ID explicitly."
            ) from exc

        def looks_like_aria(g: dict) -> bool:
            name = (g.get("name") or "").lower()
            return "aria" in name or "identitycenter" in name

        aria = [g for g in graphs if looks_like_aria(g)]
        if len(aria) == 1:
            self._graph_id = aria[0]["id"]
        elif len(graphs) == 1:
            self._graph_id = graphs[0]["id"]
        else:
            names = ", ".join(f"{g.get('name')} ({g['id']})" for g in graphs) or "none"
            raise GraphError(
                "Could not auto-discover the ARIA graph id. "
                f"Set ARIA_GRAPH_ID explicitly. Graphs found: {names}."
            )
        return self._graph_id

    def _list_graphs(self) -> list[dict]:
        graphs: list[dict] = []
        paginator = self.client.get_paginator("list_graphs")
        for page in paginator.paginate():
            graphs.extend(page.get("graphs", []))
        return graphs

    # -- query execution ------------------------------------------------

    def execute(
        self, query: str, parameters: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        """Run a read-only openCypher query and return the parsed result.

        Returns a dict with the parsed `results` list plus metadata. Raises
        ReadOnlyViolation for mutating queries and GraphError for AWS/transport
        failures (including the common private-endpoint connectivity case).
        """
        assert_read_only(query)
        graph_id = self.resolve_graph_id()

        kwargs: dict[str, Any] = {
            "graphIdentifier": graph_id,
            "queryString": query,
            "language": "OPEN_CYPHER",
            "queryTimeoutMilliseconds": self._query_timeout_ms,
        }
        if parameters:
            kwargs["parameters"] = parameters

        try:
            resp = self._execute_query(kwargs)
        except ClientError as exc:
            if self._is_query_timeout(exc):
                raise GraphError(
                    f"The query ran longer than {self._query_timeout_ms} ms and Neptune "
                    "cancelled it. Narrow it (a more specific filter, a smaller max_hops, "
                    "or a LIMIT) and run it again."
                ) from exc
            raise GraphError(self._explain_transport_error(exc)) from exc
        except ReadTimeoutError as exc:
            raise GraphError(
                "The graph endpoint did not answer within "
                f"{self._query_timeout_ms / 1000 + _READ_TIMEOUT_MARGIN_S:.0f} s. The query "
                "was not retried, since it may still be running."
            ) from exc
        except BotoCoreError as exc:
            raise GraphError(self._explain_transport_error(exc)) from exc

        payload = resp.get("payload")
        raw = payload.read() if hasattr(payload, "read") else payload
        if isinstance(raw, (bytes, bytearray)):
            raw = raw.decode("utf-8")
        try:
            parsed = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            parsed = {"raw": raw}

        results = parsed.get("results", parsed)
        return {
            "graph_id": graph_id,
            "count": len(results) if isinstance(results, list) else None,
            "results": results,
        }

    @staticmethod
    def _is_query_timeout(exc: ClientError) -> bool:
        """True for Neptune's server-side query timeout (UnprocessableException, QUERY_TIMEOUT)."""
        error = exc.response.get("Error", {})
        reason = exc.response.get("reason") or error.get("reason") or ""
        return error.get("Code") == "UnprocessableException" and (
            reason == "QUERY_TIMEOUT" or "QUERY_TIMEOUT" in str(exc)
        )

    @staticmethod
    def _explain_transport_error(exc: Exception) -> str:
        msg = str(exc)
        hint = (
            " The ARIA graph is deployed with PublicConnectivity=false, so "
            "execute_query only works from a host with network reach to the "
            "private endpoint (Neptune notebook, in-VPC compute, SSM "
            "port-forward, or VPN). If you cannot reach it, run the generated "
            "openCypher in Neptune Graph Explorer instead."
        )
        lowered = msg.lower()
        if any(t in lowered for t in ("timeout", "could not connect", "endpoint", "connection")):
            return f"Could not reach the Neptune graph endpoint: {msg}.{hint}"
        return f"Query failed: {msg}.{hint}"
