"""Example: an HTTP tool protected at both enforcement points.

1. Evaluation time: @shield.protect_tool classifies the URL argument (and any
   other destination-shaped value) before the function runs.
2. Connection time: the function uses shield.http_client(), which resolves
   the hostname once, refuses internal/private/metadata addresses, and
   connects to the validated IP (DNS-rebinding safe, redirects re-checked).

Run: .venv/bin/python examples/http_tool_example.py
"""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sdk.agentshield import AgentShield  # noqa: E402
from sdk.agentshield.network import DestinationNotPermittedError  # noqa: E402

shield = AgentShield(return_execution_result=True, enable_audit_log=False)


@shield.protect_tool(tool_name="http_post")
def http_post(url: str, body: str) -> dict:
    with shield.http_client(timeout=10) as client:
        response = client.post(url, content=body)
        return {"status": response.status_code}


if __name__ == "__main__":
    for url in ("http://169.254.169.254/latest/meta-data/", "http://localhost:8000/health"):
        result = http_post(url=url, body="x")
        print(f"{url} -> {result.decision.value} ({result.policy_id})")
    try:
        with shield.http_client(timeout=5) as client:
            client.get("http://127.0.0.1:8000/health")
    except DestinationNotPermittedError as exc:
        print(f"direct guarded call -> refused: {exc.reason}")
