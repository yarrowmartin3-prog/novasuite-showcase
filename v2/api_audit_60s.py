from collections import defaultdict, deque
from pathlib import Path
import time

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi import Header
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from parse_ports import classify, load_allowlist, parse_ss_line, severity_rank
from report_60s import build_report

app = FastAPI(title="NovaSuite 60s Audit API", version="2.1")
ALLOWLIST_PATH = Path(__file__).with_name("allowlist.json")

WINDOW_SECONDS = 60
MAX_REQUESTS_PER_WINDOW = 30
_hits: dict[str, deque[float]] = defaultdict(deque)

class SnapshotPayload(BaseModel):
    ss_output: str = Field(..., min_length=1, max_length=25000)
    lang: str = Field("fr", pattern="^(fr|en)$")

@app.middleware("http")
async def guardrails_middleware(request: Request, call_next):
    client_ip = request.client.host if request.client else "local"
    now = time.monotonic()
    q = _hits[client_ip]
    while q and now - q[0] > WINDOW_SECONDS:
        q.popleft()
    if len(q) >= MAX_REQUESTS_PER_WINDOW:
        return JSONResponse(status_code=429, content={"detail": "Rate limit exceeded"})
    q.append(now)

    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    return response

@app.post("/api/audit-60s")
def audit_60s(payload: SnapshotPayload, x_api_key: str | None = Header(default=None)):
    expected_key = os.environ.get("NOVASUITE_API_KEY")
    if expected_key and x_api_key != expected_key:
        raise HTTPException(status_code=401, detail="Invalid or missing API key")
    rules = load_allowlist(ALLOWLIST_PATH)
    buckets = {"allowed": [], "review": [], "unknown": []}

    for line in payload.ss_output.splitlines():
        entry = parse_ss_line(line)
        if not entry:
            continue
        status, reason = classify(entry, rules)
        entry["reason"] = reason
        buckets[status].append(entry)

    buckets["review"].sort(key=lambda e: (severity_rank(e), e["port"]))
    buckets["unknown"].sort(key=lambda e: (severity_rank(e), e["port"]))

    if not any(buckets.values()):
        raise HTTPException(status_code=400, detail="No valid ss -tulnp entries found")

    summary = {"review": buckets["review"], "unknown": buckets["unknown"]}
    return {
        "counts": {k: len(v) for k, v in buckets.items()},
        "summary": summary,
        "report": build_report(summary, payload.lang),
        "human_approval_required": True,
    }
