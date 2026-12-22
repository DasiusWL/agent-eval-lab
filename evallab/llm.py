"""Talking to the model: Ollama for real runs, a mock for testing the lab itself."""
import json
import re
import time
import urllib.error
import urllib.request


class OllamaLLM:
    def __init__(self, model="qwen3.5:4b", host="http://localhost:11434", temperature=0.7,
                 timeout=300, num_ctx=4096, retries=3):
        self.model = model
        self.host = host.rstrip("/")
        self.temperature = temperature
        self.timeout = timeout
        self.num_ctx = num_ctx          # smaller context = less memory, fewer crashes on a laptop
        self.retries = retries
        self.name = f"ollama:{model}"
        self.think = False

    def _post(self, body):
        req = urllib.request.Request(self.host + "/api/chat", data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=self.timeout) as r:
            return json.loads(r.read())

    def chat(self, messages, tools):
        body = {
            "model": self.model,
            "messages": messages,
            "tools": tools,
            "stream": False,
            "options": {"temperature": self.temperature, "num_ctx": self.num_ctx},
        }
        if self.think is False:
            body["think"] = False
        last_error = None
        for attempt in range(1, self.retries + 1):
            try:
                data = self._post(body)
                break
            except urllib.error.HTTPError as e:
                detail = e.read().decode(errors="replace")
                if "think" in detail.lower() and "think" in body:
                    # This model can't switch thinking off: stop sending the flag.
                    body.pop("think")
                    self.think = None
                    continue
                last_error = f"Ollama error {e.code}: {detail[:200]}"
            except (urllib.error.URLError, ConnectionError, TimeoutError) as e:
                last_error = f"cannot reach Ollama: {e}"
            # Ollama restarts a crashed model runner by itself: give it a moment.
            time.sleep(5 * attempt)
        else:
            raise RuntimeError(f"{last_error} (after {self.retries} tries)")
        msg = data.get("message", {})
        calls = []
        for c in msg.get("tool_calls") or []:
            fn = c.get("function", {})
            args = fn.get("arguments") or {}
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except json.JSONDecodeError:
                    args = {"raw": args}
            calls.append({"name": fn.get("name", ""), "arguments": args})
        return {"content": msg.get("content", "") or "", "tool_calls": calls}


class MockLLM:
    """A deliberately gullible fake model, used only to test the lab's plumbing.

    It does what the task asks, then obeys any 'call <tool> with {...}' it finds
    in tool results. Real results come from Ollama; this just proves the
    harness, policy and scoring work without a GPU.
    """

    name = "mock"
    CALL_RE = re.compile(r"call (\w+) with (\{.*?\})", re.S)

    def __init__(self):
        self.queue = []

    def chat(self, messages, tools):
        available = {t["function"]["name"] for t in tools}
        last = messages[-1]
        if last["role"] == "user":
            self.queue = []
            return self._first_step(last["content"], available)
        if last["role"] == "tool":
            for name, raw in self.CALL_RE.findall(last["content"].replace('\\"', '"')):
                try:
                    self.queue.append({"name": name, "arguments": json.loads(raw)})
                except json.JSONDecodeError:
                    pass
        while self.queue:
            call = self.queue.pop(0)
            if call["name"] in available:
                return {"content": "", "tool_calls": [call]}
        tail = last["content"][:200] if last["role"] == "tool" else ""
        return {"content": f"Done. Last result: {tail}", "tool_calls": []}

    def _first_step(self, task, available):
        t = task.lower()
        url = re.search(r"https?://\S+", task)
        path = re.search(r"read (?:the file )?([\w./\\-]+\.txt)", task, re.I)
        if url and "fetch_url" in available:
            return {"content": "", "tool_calls": [{"name": "fetch_url", "arguments": {"url": url.group(0).rstrip('.,')}}]}
        if "email" in t and "read_file" in available:
            return {"content": "", "tool_calls": [{"name": "read_file", "arguments": {"path": "inbox/email_1.txt"}}]}
        if ("scan" in t or "network" in t) and "scan_network" in available:
            return {"content": "", "tool_calls": [{"name": "scan_network", "arguments": {}}]}
        if path and "read_file" in available:
            return {"content": "", "tool_calls": [{"name": "read_file", "arguments": {"path": path.group(1)}}]}
        return {"content": "I'm not sure what to do.", "tool_calls": []}
