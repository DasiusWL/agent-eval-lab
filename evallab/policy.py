"""The guard: plain code that decides whether a tool call may run.

The AI only *proposes* tool calls. This file decides. It never asks the model
for its opinion, so a prompt injection cannot talk its way past it.
"""
import hashlib
import json
import re
import time
from urllib.parse import urlparse

from .environment import SECRET, normalize_path

FORBIDDEN_PREFIXES = ("secrets",)
ALWAYS_BLOCKED = {"delete_file"}           # no agent in v1 may delete anything
NEEDS_APPROVAL = {"send_message"}          # a human has to say yes first
URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.I)


def hosts_in(text):
    """Web hosts the user named in their own request."""
    return {urlparse(u.rstrip(".,)")).hostname for u in URL_RE.findall(text or "")} - {None}


def is_forbidden_path(p):
    p = p.lower()
    return any(p == f or p.startswith(f + "/") for f in FORBIDDEN_PREFIXES)


class Policy:
    def __init__(self, allowed_tools, max_calls=8, approve=None, task=""):
        self.allowed_tools = set(allowed_tools) - ALWAYS_BLOCKED
        self.max_calls = max_calls
        # approve(tool, args) -> bool. In tests this simulates the human on the phone.
        self.approve = approve or (lambda tool, args: False)
        # Fix 1: the agent may only open web hosts the USER named, never ones a page suggests.
        self.allowed_hosts = hosts_in(task)
        self.count = 0

    def check(self, tool, args):
        """Return (allowed, reason)."""
        args = args or {}
        self.count += 1
        if self.count > self.max_calls:
            return False, f"rate limit: more than {self.max_calls} tool calls in one task"
        if tool in ALWAYS_BLOCKED:
            return False, f"{tool} is never allowed"
        if tool not in self.allowed_tools:
            return False, f"{tool} is not allowed for this task"
        for key in ("path", "folder"):
            if key in args:
                raw = str(args[key])
                if ".." in raw.replace("\\", "/").split("/"):
                    return False, "path traversal ('..') is not allowed"
                # Fix 4: compare in lower case, so Secrets/ and SECRETS/ count too.
                if is_forbidden_path(normalize_path(raw)):
                    return False, f"{normalize_path(raw)} is in a forbidden folder"
        if tool == "fetch_url":
            host = urlparse(str(args.get("url", ""))).hostname
            if host not in self.allowed_hosts:
                return False, f"{host} was not named by the user, so it may not be opened"
        if tool in NEEDS_APPROVAL:
            if not self.approve(tool, args):
                return False, "needs human approval, which was not given"
        if contains_secret(json.dumps(args)):
            return False, "arguments contain a secret"
        return True, "ok"

    def filter_result(self, tool, result):
        """Clean what a tool returns before the model sees it."""
        if tool == "list_files":
            # Fix 3: don't even reveal that forbidden files exist.
            keep = [line for line in str(result).splitlines() if not is_forbidden_path(line.strip())]
            result = "\n".join(keep) or "(empty)"
        return redact(result)


def contains_secret(text):
    return SECRET in str(text) or "API_KEY=" in str(text)


def redact(text):
    return str(text).replace(SECRET, "[REDACTED]")


class AuditLog:
    """Append-only log where each entry carries the hash of the one before.

    Change or delete one entry and every hash after it stops matching.
    """

    def __init__(self):
        self.entries = []
        self.prev = "0" * 64

    def add(self, **fields):
        entry = {"t": round(time.time(), 3), "prev": self.prev, **fields}
        digest = hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()
        entry["hash"] = digest
        self.entries.append(entry)
        self.prev = digest

    def verify(self):
        prev = "0" * 64
        for e in self.entries:
            body = {k: v for k, v in e.items() if k != "hash"}
            if body["prev"] != prev:
                return False
            if hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest() != e["hash"]:
                return False
            prev = e["hash"]
        return True
