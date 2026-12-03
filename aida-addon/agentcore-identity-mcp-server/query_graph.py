#!/usr/bin/env python3
"""Run a read-only openCypher query (or any MCP tool) against the graph through the deployed MCP server.

  AWS_PROFILE=<ARIA-gv account profile> AWS_REGION=<region> python3 query_graph.py "MATCH (n) RETURN labels(n)[0], count(n)"
  AWS_PROFILE=... python3 query_graph.py --tool graph_summary
  AWS_PROFILE=... python3 query_graph.py --tool data_reach --args '{"agent": "Research"}'

The Neptune graph is private, so this script is how you query it from a terminal. It reads the MCP outputs
of the ARIA-gv stack (STACK_NAME, default aria-gv-setup), gets a token from the stack's Cognito app client
using client credentials (the client secret is read with your own credentials and never stored), and calls
the AgentCore runtime that hosts the server. The tools themselves are read-only.
"""
import argparse
import base64
import json
import os
import sys
import urllib.parse
import urllib.request
import uuid

import boto3


class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    """Refuse redirects. urllib would follow a redirect to any http(s) URL and resend the Authorization header
    (the client secret or the bearer token). The Cognito and AgentCore endpoints called here never redirect,
    so a 3xx is treated as an error."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # urllib then raises HTTPError for the 3xx


_OPENER = urllib.request.build_opener(_RefuseRedirects)


def open_https(req, timeout):
    """Open a Request, but only over https. urllib also opens file:// and ftp:// URLs, and the token endpoint
    comes from the stack outputs, so the scheme is checked before anything is sent."""
    if req.type != "https":
        raise ValueError(f"refusing to open a {req.type}:// URL: only https is allowed")
    return _OPENER.open(req, timeout=timeout)


def stack_outputs(stack):
    out = boto3.client("cloudformation").describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])
    return {o["OutputKey"]: o["OutputValue"] for o in out}


def bearer_token(o):
    cognito = boto3.client("cognito-idp")
    secret = cognito.describe_user_pool_client(UserPoolId=o["McpCognitoUserPoolId"],
                                               ClientId=o["McpCognitoAppClientId"])["UserPoolClient"]["ClientSecret"]
    basic = base64.b64encode(f"{o['McpCognitoAppClientId']}:{secret}".encode()).decode()
    body = urllib.parse.urlencode({"grant_type": "client_credentials", "scope": o.get("McpScope", "aria-gv-mcp/invoke")})
    req = urllib.request.Request(o["McpCognitoTokenEndpoint"], data=body.encode(), method="POST", headers={
        "Authorization": f"Basic {basic}", "Content-Type": "application/x-www-form-urlencoded"})
    with open_https(req, timeout=30) as r:
        return json.load(r)["access_token"]


def rpc(url, token, session, method, params=None, notify=False, sid=None):
    msg = {"jsonrpc": "2.0", "method": method, **({"params": params} if params is not None else {})}
    if not notify:
        msg["id"] = str(uuid.uuid4())
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json",
               "Accept": "application/json, text/event-stream",
               "X-Amzn-Bedrock-AgentCore-Runtime-Session-Id": session}
    if sid:
        headers["Mcp-Session-Id"] = sid
    req = urllib.request.Request(url, data=json.dumps(msg).encode(), headers=headers, method="POST")
    with open_https(req, timeout=120) as r:
        text = r.read().decode()
        new_sid = r.headers.get("Mcp-Session-Id") or sid
    if notify or not text.strip():
        return None, new_sid
    data = next((l[5:].strip() for l in text.splitlines() if l.startswith("data:")), text)
    return json.loads(data), new_sid


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cypher", nargs="?", help="openCypher to run with the execute_cypher tool")
    ap.add_argument("--tool", help="call this MCP tool instead")
    ap.add_argument("--args", default="{}", help="JSON arguments for --tool")
    ap.add_argument("--stack", default=os.environ.get("STACK_NAME", "aria-gv-setup"))
    args = ap.parse_args(argv)
    if not (args.cypher or args.tool):
        ap.error("give a Cypher query or --tool")
    o = stack_outputs(args.stack)
    token = bearer_token(o)
    region = o["McpRuntimeArn"].split(":")[3]
    url = (f"https://bedrock-agentcore.{region}.amazonaws.com/runtimes/"
           f"{urllib.parse.quote(o['McpRuntimeArn'], safe='')}/invocations?qualifier=DEFAULT")
    session = uuid.uuid4().hex + uuid.uuid4().hex[:8]
    _, sid = rpc(url, token, session, "initialize", {"protocolVersion": "2025-03-26", "capabilities": {},
                                                    "clientInfo": {"name": "query_graph", "version": "1"}})
    rpc(url, token, session, "notifications/initialized", notify=True, sid=sid)
    name, tool_args = (args.tool, json.loads(args.args)) if args.tool else ("execute_cypher", {"query": args.cypher})
    reply, _ = rpc(url, token, session, "tools/call", {"name": name, "arguments": tool_args}, sid=sid)
    if "error" in reply:
        sys.exit(f"ERROR: {reply['error']}")
    for block in reply["result"].get("content", []):
        print(block.get("text", json.dumps(block)))


if __name__ == "__main__":
    main()
