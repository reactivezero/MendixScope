"""MendixScope — scan-to-scan diff (retest support).

Given two finished scans of the same target, compute what changed: findings
opened/closed, entity read-access deltas, service exposure, surface and debugger
status. Used by the retest view to verify a client actually fixed what we reported.

MendixScope — a ReactiveZero security tool.
Copyright (c) 2026 ReactiveZero (https://reactivezero.com). MIT License.
"""
from __future__ import annotations

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _finding_key(f: dict) -> str:
    return f"{f.get('section') or ''}|{f.get('title') or ''}"


def _findings_index(result: dict) -> dict[str, dict]:
    return {_finding_key(f): f for f in (result.get("findings") or [])}


def _entity_access(result: dict) -> dict[str, dict]:
    return {e.get("entity"): e for e in (result.get("entities") or []) if e.get("entity")}


def _svc_hits(result: dict) -> dict[str, dict]:
    return {h.get("url"): h for h in ((result.get("services") or {}).get("hits") or []) if h.get("url")}


def build_scan_diff(old: dict, new: dict) -> dict:
    """Structured delta from `old` scan to `new` scan (both are db.get_scan dicts)."""
    ro, rn = old.get("result") or {}, new.get("result") or {}

    fo, fn = _findings_index(ro), _findings_index(rn)
    opened = [fn[k] for k in fn.keys() - fo.keys()]
    resolved = [fo[k] for k in fo.keys() - fn.keys()]
    still = [fn[k] for k in fo.keys() & fn.keys()]
    for lst in (opened, resolved, still):
        lst.sort(key=lambda f: SEV_ORDER.get(f.get("severity"), 9))

    eo, en = _entity_access(ro), _entity_access(rn)
    ent_changes = []
    for ent in sorted(eo.keys() | en.keys()):
        a_old = str(eo.get(ent, {}).get("access")) if ent in eo else None
        a_new = str(en.get(ent, {}).get("access")) if ent in en else None
        if a_old != a_new:
            ent_changes.append({"entity": ent, "old": a_old, "new": a_new,
                                "old_count": eo.get(ent, {}).get("count"),
                                "new_count": en.get(ent, {}).get("count")})

    so, sn = _svc_hits(ro), _svc_hits(rn)
    svc_opened = [sn[u] for u in sorted(sn.keys() - so.keys())]
    svc_closed = [so[u] for u in sorted(so.keys() - sn.keys())]

    do, dn = (ro.get("debugger") or {}), (rn.get("debugger") or {})
    debugger = None
    if do.get("enabled") != dn.get("enabled") or do.get("password") != dn.get("password"):
        debugger = {"old": {"enabled": do.get("enabled"), "password": do.get("password")},
                    "new": {"enabled": dn.get("enabled"), "password": dn.get("password")}}

    def _sev_counts(r):
        c = {}
        for f in (r.get("findings") or []):
            c[f.get("severity")] = c.get(f.get("severity"), 0) + 1
        return c

    return {
        "old": {"id": old.get("id"), "started": old.get("started"), "auth": old.get("auth"),
                "sev": _sev_counts(ro)},
        "new": {"id": new.get("id"), "started": new.get("started"), "auth": new.get("auth"),
                "sev": _sev_counts(rn)},
        "base_url": new.get("base_url"),
        "findings": {"opened": opened, "resolved": resolved, "unchanged": still},
        "entities": ent_changes,
        "services": {"opened": svc_opened, "closed": svc_closed},
        "debugger": debugger,
    }
