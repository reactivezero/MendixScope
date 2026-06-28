"""MendixScope — FastAPI app: scanning, persistence, live microflow/extraction.

MendixScope — a ReactiveZero security tool.
Copyright (c) 2026 ReactiveZero (https://reactivezero.com). MIT License.
"""
from __future__ import annotations

import asyncio
import json
import os
import time

from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import db
from .recon import (MendixRecon, execute_microflow, retrieve_xpath,
                    bruteforce_debugger_stream, DEBUGGER_PWDS)

FRONTEND_DIR = os.path.join(os.path.dirname(__file__), "..", "frontend")

# in-memory registry of running scans -> {events: [...], done: bool}
RUNS: dict[int, dict] = {}


@asynccontextmanager
async def lifespan(_app: FastAPI):
    db.init_db()
    yield


app = FastAPI(title="MendixScope", version="1.0", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])


# ------------------------------- models ------------------------------------ #
class ScanReq(BaseModel):
    base_url: str
    username: str | None = None
    password: str | None = None
    label: str | None = None
    rows: int = 5
    extract: bool = True
    services: bool = True
    debugger: bool = True
    extra_services: str | None = None
    extra_entities: str | None = None


class ExecReq(BaseModel):
    base_url: str
    action_hash: str
    applyto: str = "none"
    guids: list[str] | None = None
    username: str | None = None
    password: str | None = None


class RetrieveReq(BaseModel):
    base_url: str
    xpath: str
    amount: int = 20
    attrs: dict | None = None
    username: str | None = None
    password: str | None = None


class DebuggerBruteReq(BaseModel):
    base_url: str
    words: list[str] | None = None
    include_builtin: bool = True
    concurrency: int = 8


# ------------------------------- scanning ---------------------------------- #
async def _run_scan(scan_id: int, req: ScanReq):
    reg = RUNS[scan_id]
    log: list[dict] = []
    result = None
    options = {
        "rows": req.rows, "extract": req.extract, "services": req.services,
        "debugger": req.debugger, "extra_services": req.extra_services,
        "extra_entities": req.extra_entities,
    }
    eng = MendixRecon(req.base_url, req.username, req.password, options)
    try:
        async for ev in eng.run():
            ev["t"] = time.time()
            reg["events"].append(ev)
            if ev.get("type") in ("log", "finding"):
                log.append(ev)
            if ev.get("type") == "done":
                result = ev.get("result")
        db.finish_scan(scan_id, "done", result, log)
    except Exception as ex:  # noqa
        err = {"type": "log", "level": "flag", "msg": f"scan error: {ex}", "t": time.time()}
        reg["events"].append(err)
        db.finish_scan(scan_id, "error", eng.result, log + [err])
    finally:
        reg["done"] = True


@app.post("/api/scans")
async def start_scan(req: ScanReq):
    base = req.base_url.strip().rstrip("/")
    if not base.startswith(("http://", "https://")):
        raise HTTPException(400, "base_url must start with http:// or https://")
    tid = db.upsert_target(base, req.label)
    sid = db.create_scan(tid, base, req.username or "none")
    RUNS[sid] = {"events": [], "done": False}
    req.base_url = base
    asyncio.create_task(_run_scan(sid, req))
    return {"scan_id": sid, "target_id": tid}


@app.get("/api/scans/{scan_id}/stream")
async def stream_scan(scan_id: int):
    async def gen():
        idx = 0
        # if not in registry (e.g. server restarted), replay persisted log
        if scan_id not in RUNS:
            scan = db.get_scan(scan_id)
            if scan and scan.get("log"):
                for ev in scan["log"]:
                    yield f"data: {json.dumps(ev)}\n\n"
            yield f"data: {json.dumps({'type': 'done', 'replay': True})}\n\n"
            return
        while True:
            reg = RUNS.get(scan_id)
            if not reg:
                break
            evs = reg["events"]
            while idx < len(evs):
                yield f"data: {json.dumps(evs[idx])}\n\n"
                idx += 1
            if reg["done"] and idx >= len(reg["events"]):
                break
            await asyncio.sleep(0.2)
        await asyncio.sleep(2)
        RUNS.pop(scan_id, None)
    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.get("/api/scans")
async def get_scans():
    return db.list_scans()


@app.get("/api/scans/{scan_id}")
async def get_scan(scan_id: int):
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(404, "scan not found")
    return scan


@app.delete("/api/scans/{scan_id}")
async def del_scan(scan_id: int):
    db.delete_scan(scan_id)
    RUNS.pop(scan_id, None)
    return {"ok": True}


@app.get("/api/targets")
async def get_targets():
    return db.list_targets()


# ----------------------------- live actions -------------------------------- #
@app.post("/api/live/execute")
async def live_execute(req: ExecReq):
    """Invoke a microflow by its action hash. May be STATE-CHANGING — authorized use only."""
    try:
        return await execute_microflow(req.base_url, req.action_hash, req.applyto,
                                       req.guids, req.username, req.password)
    except Exception as ex:
        raise HTTPException(502, f"execute failed: {ex}")


@app.post("/api/live/retrieve")
async def live_retrieve(req: RetrieveReq):
    """Run a retrieve_by_xpath in a live (guest or auth) session — extraction."""
    try:
        return await retrieve_xpath(req.base_url, req.xpath, req.amount,
                                    req.attrs, req.username, req.password)
    except Exception as ex:
        raise HTTPException(502, f"retrieve failed: {ex}")


@app.post("/api/live/debugger-brute")
async def live_debugger_brute(req: DebuggerBruteReq):
    """Stream a /debugger/ password brute force (NDJSON). Authorized testing only."""
    base = req.base_url.strip().rstrip("/")
    if not base.startswith(("http://", "https://")):
        raise HTTPException(400, "base_url must start with http:// or https://")
    words = list(req.words or [])
    if req.include_builtin:
        words = DEBUGGER_PWDS + words

    async def gen():
        try:
            async for ev in bruteforce_debugger_stream(base, words, req.concurrency):
                yield json.dumps(ev) + "\n"
        except Exception as ex:  # noqa
            yield json.dumps({"type": "error", "msg": f"brute error: {ex}"}) + "\n"

    return StreamingResponse(gen(), media_type="application/x-ndjson",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.get("/api/health")
async def health():
    return {"ok": True, "service": "mendixscope"}


# ----------------------------- static frontend ----------------------------- #
@app.get("/")
async def index():
    return FileResponse(os.path.join(FRONTEND_DIR, "index.html"))


app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="static")
