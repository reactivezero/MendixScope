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
from . import recon
from .recon import (MendixRecon, execute_microflow, retrieve_xpath, retrieve_candidates,
                    bruteforce_debugger_stream, DEBUGGER_PWDS, verify_session,
                    access_matrix_stream, DEFAULT_ENTITIES)
from .xlsx import build_entities_workbook, build_compare_workbook, build_scan_report_workbook
from .diffing import build_scan_diff
from .compare_report import build_compare_report

FRONTEND_DIR = os.path.join(os.path.dirname(__file__), "..", "frontend")

# in-memory registry of running scans -> {events: [...], done: bool}
RUNS: dict[int, dict] = {}
# in-memory registry of running access-compares -> {events: [...], done: bool}
CRUNS: dict[int, dict] = {}


@asynccontextmanager
async def lifespan(_app: FastAPI):
    db.init_db()
    yield


app = FastAPI(title="MendixScope", version="1.0", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])


def _clean_proxy(p: str | None) -> str | None:
    """Validate + normalize an optional outbound HTTP(S)/SOCKS5 proxy URL."""
    p = (p or "").strip()
    if not p:
        return None
    if not p.startswith(("http://", "https://", "socks5://", "socks5h://")):
        raise HTTPException(400, "proxy must start with http://, https://, or socks5://")
    return p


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
    proxy: str | None = None
    cookie: str | None = None
    headers: dict | None = None
    delay: float | None = None


class ExecReq(BaseModel):
    base_url: str
    action_hash: str
    applyto: str = "none"
    guids: list[str] | None = None
    username: str | None = None
    password: str | None = None
    proxy: str | None = None
    cookie: str | None = None
    headers: dict | None = None
    delay: float | None = None


class RetrieveReq(BaseModel):
    base_url: str
    xpath: str
    amount: int = 20
    attrs: dict | None = None
    username: str | None = None
    password: str | None = None
    proxy: str | None = None
    cookie: str | None = None
    headers: dict | None = None
    delay: float | None = None


class CandidatesReq(BaseModel):
    base_url: str
    entity: str
    amount: int = 25
    username: str | None = None
    password: str | None = None
    proxy: str | None = None
    cookie: str | None = None
    headers: dict | None = None
    delay: float | None = None


class ReauthReq(BaseModel):
    base_url: str
    username: str | None = None
    password: str | None = None
    cookie: str | None = None
    headers: dict | None = None
    proxy: str | None = None
    delay: float | None = None


class DebuggerBruteReq(BaseModel):
    base_url: str
    words: list[str] | None = None
    include_builtin: bool = True
    concurrency: int = 8
    proxy: str | None = None


class IdentityReq(BaseModel):
    label: str | None = None
    username: str | None = None
    password: str | None = None
    cookie: str | None = None
    headers: dict | None = None


class CompareReq(BaseModel):
    base_url: str
    proxy: str | None = None
    delay: float | None = None
    deep: bool = False
    probe_create: bool = False
    entities: list[str] | None = None
    identities: list[IdentityReq]


# ------------------------------- scanning ---------------------------------- #
async def _run_scan(scan_id: int, req: ScanReq):
    reg = RUNS[scan_id]
    log: list[dict] = []
    result = None
    options = {
        "rows": req.rows, "extract": req.extract, "services": req.services,
        "debugger": req.debugger, "extra_services": req.extra_services,
        "extra_entities": req.extra_entities, "proxy": req.proxy,
        "cookie": req.cookie, "headers": req.headers, "delay": req.delay,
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
    req.proxy = _clean_proxy(req.proxy)
    auth_label = req.username or ("cookie/header" if (req.cookie or req.headers) else "none")
    tid = db.upsert_target(base, req.label)
    sid = db.create_scan(tid, base, auth_label)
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


@app.get("/api/scans/{scan_id}/diff/{other_id}")
async def diff_scans(scan_id: int, other_id: int):
    """Retest delta from `other_id` (baseline) -> `scan_id` (newer). Order-normalized."""
    a, b = db.get_scan(other_id), db.get_scan(scan_id)
    if not a or not b:
        raise HTTPException(404, "scan not found")
    old, new = (a, b) if (a.get("started") or 0) <= (b.get("started") or 0) else (b, a)
    return build_scan_diff(old, new)


# ----------------------------- live actions -------------------------------- #
@app.post("/api/live/execute")
async def live_execute(req: ExecReq):
    """Invoke a microflow by its action hash. May be STATE-CHANGING — authorized use only."""
    proxy = _clean_proxy(req.proxy)
    try:
        return await execute_microflow(req.base_url, req.action_hash, req.applyto,
                                       req.guids, req.username, req.password, proxy,
                                       cookie=req.cookie, headers=req.headers, delay=req.delay or 0)
    except Exception as ex:
        raise HTTPException(502, f"execute failed: {ex}")


@app.post("/api/live/retrieve")
async def live_retrieve(req: RetrieveReq):
    """Run a retrieve_by_xpath in a live (guest or auth) session — extraction."""
    proxy = _clean_proxy(req.proxy)
    try:
        return await retrieve_xpath(req.base_url, req.xpath, req.amount,
                                    req.attrs, req.username, req.password, proxy,
                                    cookie=req.cookie, headers=req.headers, delay=req.delay or 0)
    except Exception as ex:
        raise HTTPException(502, f"retrieve failed: {ex}")


@app.post("/api/live/reauth")
async def live_reauth(req: ReauthReq):
    """Re-establish a live session (login / cookie / guest) and report roles — the
    'Re-authenticate' control after a session lapses on a long cooldown."""
    base = req.base_url.strip().rstrip("/")
    if not base.startswith(("http://", "https://")):
        raise HTTPException(400, "base_url must start with http:// or https://")
    proxy = _clean_proxy(req.proxy)
    try:
        return await verify_session(base, req.username, req.password, proxy,
                                    cookie=req.cookie, headers=req.headers, delay=req.delay or 0)
    except Exception as ex:
        raise HTTPException(502, f"reauth failed: {ex}")


@app.post("/api/live/candidates")
async def live_candidates(req: CandidatesReq):
    """List objects of an entity as guid + human label, to suggest microflow guids."""
    proxy = _clean_proxy(req.proxy)
    if not recon.ENTITY_RE.match((req.entity or "").strip()):
        raise HTTPException(400, "entity must look like Module.Entity")
    try:
        return await retrieve_candidates(req.base_url, req.entity.strip(), req.amount,
                                         req.username, req.password, proxy,
                                         cookie=req.cookie, headers=req.headers, delay=req.delay or 0)
    except Exception as ex:
        raise HTTPException(502, f"candidates failed: {ex}")


@app.post("/api/live/debugger-brute")
async def live_debugger_brute(req: DebuggerBruteReq):
    """Stream a /debugger/ password brute force (NDJSON). Authorized testing only."""
    base = req.base_url.strip().rstrip("/")
    if not base.startswith(("http://", "https://")):
        raise HTTPException(400, "base_url must start with http:// or https://")
    proxy = _clean_proxy(req.proxy)
    words = list(req.words or [])
    if req.include_builtin:
        words = DEBUGGER_PWDS + words

    async def gen():
        try:
            async for ev in bruteforce_debugger_stream(base, words, req.concurrency, proxy):
                yield json.dumps(ev) + "\n"
        except Exception as ex:  # noqa
            yield json.dumps({"type": "error", "msg": f"brute error: {ex}"}) + "\n"

    return StreamingResponse(gen(), media_type="application/x-ndjson",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# ----------------------------- access compare -------------------------------- #
def _normalize_identities(identities: list[IdentityReq]) -> list[dict]:
    seen: dict[str, int] = {}
    out = []
    for i in identities:
        cookie = (i.cookie or "").strip() or None
        default = i.username or ("cookie/header" if (cookie or i.headers) else "guest")
        label = (i.label or default).strip() or "guest"
        seen[label] = seen.get(label, 0) + 1
        if seen[label] > 1:
            label = f"{label} ({seen[label]})"
        out.append({"label": label, "username": (i.username or "").strip() or None,
                    "password": i.password or "", "cookie": cookie, "headers": i.headers or None})
    return out


async def _run_compare(compare_id: int, base: str, entities: list[str], identities: list[dict],
                       proxy: str | None, delay: float, deep: bool, probe_create: bool):
    reg = CRUNS[compare_id]
    log: list[dict] = []
    rows: list[dict] = []
    pub_identities = [{"label": i["label"], "username": i["username"]} for i in identities]
    try:
        async for ev in access_matrix_stream(base, entities, identities, proxy,
                                             delay=delay, deep=deep, probe_create=probe_create):
            reg["events"].append(ev)
            if ev.get("type") == "log":
                log.append(ev)
            elif ev.get("type") == "row":
                rows.append(ev["row"])
            elif ev.get("type") == "done":
                rows = ev.get("rows", rows)
        db.finish_compare(compare_id, "done",
                          {"identities": pub_identities, "entities": entities, "rows": rows}, log)
    except Exception as ex:  # noqa
        err = {"type": "log", "level": "flag", "msg": f"compare error: {ex}"}
        reg["events"].append(err)
        db.finish_compare(compare_id, "error",
                          {"identities": pub_identities, "entities": entities, "rows": rows}, log + [err])
    finally:
        reg["done"] = True


@app.post("/api/compares")
async def start_compare(req: CompareReq):
    """Run entity read-access enumeration across several credentials/guest and diff the results."""
    base = req.base_url.strip().rstrip("/")
    if not base.startswith(("http://", "https://")):
        raise HTTPException(400, "base_url must start with http:// or https://")
    if not req.identities:
        raise HTTPException(400, "at least one identity is required")
    proxy = _clean_proxy(req.proxy)
    identities = _normalize_identities(req.identities)
    entities = [e.strip() for e in (req.entities or []) if e and e.strip()] or list(DEFAULT_ENTITIES)
    cid = db.create_compare(base, entities, [{"label": i["label"], "username": i["username"]} for i in identities])
    CRUNS[cid] = {"events": [], "done": False}
    asyncio.create_task(_run_compare(cid, base, entities, identities, proxy,
                                     req.delay or 0, req.deep, req.probe_create))
    return {"compare_id": cid}


@app.get("/api/compares/{compare_id}/stream")
async def stream_compare(compare_id: int):
    async def gen():
        idx = 0
        if compare_id not in CRUNS:
            c = db.get_compare(compare_id)
            if c and c.get("log"):
                for ev in c["log"]:
                    yield f"data: {json.dumps(ev)}\n\n"
            yield f"data: {json.dumps({'type': 'done', 'replay': True})}\n\n"
            return
        while True:
            reg = CRUNS.get(compare_id)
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
        CRUNS.pop(compare_id, None)
    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.get("/api/compares")
async def get_compares():
    return db.list_compares()


@app.get("/api/compares/{compare_id}")
async def get_compare(compare_id: int):
    c = db.get_compare(compare_id)
    if not c:
        raise HTTPException(404, "compare not found")
    return c


@app.delete("/api/compares/{compare_id}")
async def del_compare(compare_id: int):
    db.delete_compare(compare_id)
    CRUNS.pop(compare_id, None)
    return {"ok": True}


# ----------------------------- xlsx export ----------------------------------- #
@app.get("/api/scans/{scan_id}/export/entities.xlsx")
async def export_scan_entities(scan_id: int):
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(404, "scan not found")
    buf = build_entities_workbook(scan)
    return StreamingResponse(
        buf, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="mendixscope_entities_{scan_id}.xlsx"'})


@app.get("/api/scans/{scan_id}/export/report.xlsx")
async def export_scan_report(scan_id: int):
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(404, "scan not found")
    buf = build_scan_report_workbook(scan)
    return StreamingResponse(
        buf, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="mendixscope_report_{scan_id}.xlsx"'})


@app.get("/api/compares/{compare_id}/report")
async def compare_report(compare_id: int):
    """Role-difference analysis of a compare: per-role reach, pairwise deltas, findings."""
    c = db.get_compare(compare_id)
    if not c:
        raise HTTPException(404, "compare not found")
    return build_compare_report(c)


@app.get("/api/compares/{compare_id}/export.xlsx")
async def export_compare(compare_id: int):
    c = db.get_compare(compare_id)
    if not c:
        raise HTTPException(404, "compare not found")
    buf = build_compare_workbook(c)
    return StreamingResponse(
        buf, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="mendixscope_compare_{compare_id}.xlsx"'})


@app.get("/api/health")
async def health():
    return {"ok": True, "service": "mendixscope"}


# ----------------------------- static frontend ----------------------------- #
@app.get("/")
async def index():
    return FileResponse(os.path.join(FRONTEND_DIR, "index.html"))


app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="static")
