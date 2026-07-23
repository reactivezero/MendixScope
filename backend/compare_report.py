"""MendixScope — access-compare role-difference report.

Turns an access-compare matrix (entities x identities) into a human-readable
authorization analysis: per-role reach profiles, pairwise role deltas, ranked
divergences, and a findings list. One pure builder feeds the JSON endpoint, the
on-screen report, and the Excel export.

Key distinction the report is built on:
  * PERMISSION reach — entities a role is granted read access to. A retrieve that
    returns rows OR zero rows ("read"/"empty") means the role passes the entity's
    read rule; "denied" means it does not. Permission reach is the authoritative
    signal for how role *authorization* differs and is what drives pairwise diffs,
    redundancy, monotonicity and the reach ranking.
  * DATA reach — entities where the role actually sees objects ("read" with count).
    This is environment-dependent (an entity can be empty for one role only because
    no rows match its row-level constraint), so it is reported as a secondary metric
    and NEVER used to claim an authorization difference.

MendixScope — a ReactiveZero security tool.
Copyright (c) 2026 ReactiveZero (https://reactivezero.com). MIT License.
"""
from __future__ import annotations

import re

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Entities whose *content* is inherently identity/security-sensitive regardless of app.
SENSITIVE_ENTITIES = {
    "System.User", "Administration.Account", "System.UserRole", "System.Session",
    "System.FileDocument", "System.Image",
}
# Entity-name patterns that mark sensitive / PII / credential data.
SENSITIVE_RE = re.compile(
    r"user|account|session|role|permission|password|secret|token|apikey|api_key|"
    r"credential|oauth|auth|bsn|iban|kenteken|email|mail|phone|tele|address|adres|"
    r"naam|persoon|betaling|payment|invoice|factuur|document|attachment|bijlage",
    re.I)
# Narrower: stored authentication material — being granted these is a credential exposure.
CREDENTIAL_RE = re.compile(
    r"apikey|api_key|accesstoken|access_token|\btoken\b|password|secret|"
    r"credential|oauth|basicauth|authentication", re.I)


def _is_sensitive(entity: str) -> bool:
    return entity in SENSITIVE_ENTITIES or bool(SENSITIVE_RE.search(entity or ""))


def _is_credential(entity: str) -> bool:
    return bool(CREDENTIAL_RE.search(entity or ""))


def _cell(row: dict, label: str) -> dict:
    return (row.get("results") or {}).get(label) or {}


def _permitted(cell: dict) -> bool:
    """Role passes the entity's read rule (returned rows or an empty set)."""
    return cell.get("access") in ("read", "empty")


def _has_data(cell: dict) -> bool:
    return cell.get("access") == "read"


def _sig(cell: dict) -> tuple:
    """Divergence signature: observed access + create access (mirrors the matrix)."""
    return (cell.get("access"), cell.get("create"))


def build_compare_report(compare: dict) -> dict:
    """Analyze a stored compare (db.get_compare dict) into a role-difference report."""
    result = compare.get("result") or {}
    identities = result.get("identities") or compare.get("identities") or []
    rows = result.get("rows") or []
    labels = [i.get("label") for i in identities]
    username_of = {i.get("label"): i.get("username") for i in identities}
    guest_labels = [l for l in labels if not username_of.get(l)]  # no username => anonymous

    deep = any(_cell(r, l).get("attrs") is not None for r in rows for l in labels)
    probed = any(_cell(r, l).get("create") is not None for r in rows for l in labels)

    # ---- per-identity reach profile -------------------------------------- #
    perm_set: dict[str, set] = {}   # entities the role is GRANTED read on (read|empty)
    data_set: dict[str, set] = {}   # entities where the role sees actual rows (read)
    create_set: dict[str, set] = {}
    profiles: dict[str, dict] = {}
    for l in labels:
        permitted, with_data, empty, denied, creates = [], [], [], [], []
        no_session = False
        total_objs = 0
        for r in rows:
            c = _cell(r, l)
            ent = r.get("entity")
            acc = c.get("access")
            if acc == "read":
                permitted.append(ent); with_data.append(ent)
                total_objs += c.get("count") or 0
            elif acc == "empty":
                permitted.append(ent); empty.append(ent)
            elif acc == "no-session":
                no_session = True
            else:
                denied.append(ent)
            if c.get("create") == "allowed":
                creates.append(ent)
        perm_set[l] = set(permitted)
        data_set[l] = set(with_data)
        create_set[l] = set(creates)
        profiles[l] = {
            "label": l, "username": username_of.get(l), "is_guest": l in guest_labels,
            "no_session": no_session,
            "permitted": sorted(permitted), "permitted_n": len(permitted),
            "with_data": sorted(with_data), "with_data_n": len(with_data),
            "empty_n": len(empty), "denied_n": len(denied),
            "total_objects": total_objs,
            "sensitive_permitted": sorted(e for e in permitted if _is_sensitive(e)),
            "sensitive_with_data": sorted(e for e in with_data if _is_sensitive(e)),
            "create": sorted(creates),
        }

    # entities only one identity is permitted (its exclusive authorization)
    for l in labels:
        others = set().union(*[perm_set[o] for o in labels if o != l]) if len(labels) > 1 else set()
        profiles[l]["exclusive"] = sorted(perm_set[l] - others)

    # reach order: most entities permitted, then most data; no-session sinks to bottom
    order = sorted(labels, key=lambda l: (profiles[l]["no_session"],
                                          -profiles[l]["permitted_n"],
                                          -profiles[l]["total_objects"]))
    for rank, l in enumerate(order):
        profiles[l]["rank"] = rank
    role_profiles = [profiles[l] for l in order]

    # ---- pairwise role deltas — PERMISSION grants (authoritative) --------- #
    active = [l for l in order if not profiles[l]["no_session"]]
    pairwise = []
    for i, a in enumerate(active):
        for b in active[i + 1:]:
            a_only = sorted(perm_set[a] - perm_set[b])
            b_only = sorted(perm_set[b] - perm_set[a])
            # data-only differences (same permission, different populated set) — informational
            data_only_a = sorted((data_set[a] - data_set[b]) & (perm_set[a] & perm_set[b]))
            data_only_b = sorted((data_set[b] - data_set[a]) & (perm_set[a] & perm_set[b]))
            if not (a_only or b_only or data_only_a or data_only_b):
                continue
            pairwise.append({
                "a": a, "b": b,
                "a_only": a_only, "b_only": b_only,
                "a_only_sensitive": [e for e in a_only if _is_sensitive(e)],
                "b_only_sensitive": [e for e in b_only if _is_sensitive(e)],
                "data_only_a": data_only_a, "data_only_b": data_only_b,
                "shared_permitted": len(perm_set[a] & perm_set[b]),
                "permission_identical": not a_only and not b_only,
            })

    # ---- divergences ranked by sensitivity then reader spread ------------- #
    divergences = []
    for r in rows:
        ent = r.get("entity")
        sigs = {_sig(_cell(r, l)) for l in labels if _cell(r, l).get("access") != "no-session"}
        if len(sigs) <= 1:
            continue
        permitted_by = [l for l in labels if _permitted(_cell(r, l))]
        data_by = [l for l in labels if _has_data(_cell(r, l))]
        divergences.append({
            "entity": ent, "sensitive": _is_sensitive(ent), "credential": _is_credential(ent),
            "permitted_by": permitted_by, "data_by": data_by, "spread": len(permitted_by),
            # permission-divergent = the GRANT differs (not just data population); a failed
            # login (no-session) is not a denial, so it is excluded — never claims a grant diff
            "permission_divergent": len({_permitted(_cell(r, l)) for l in labels
                                         if _cell(r, l).get("access") != "no-session"}) > 1,
            "cells": {l: {"access": _cell(r, l).get("access"),
                          "count": _cell(r, l).get("count"),
                          "create": _cell(r, l).get("create")} for l in labels},
        })
    divergences.sort(key=lambda d: (not d["credential"], not d["sensitive"],
                                    not d["permission_divergent"], -d["spread"], d["entity"]))

    # ---- posture --------------------------------------------------------- #
    # monotonic = permission reach forms a clean chain (each role's grant ⊆ the next-higher)
    monotonic = all(perm_set[active[i + 1]] <= perm_set[active[i]] for i in range(len(active) - 1))
    # redundancy is about consolidating *authenticated* roles; guest==role is an anon finding, not redundancy
    auth_active = [l for l in active if l not in guest_labels]
    redundant = _redundant_groups(auth_active, perm_set, create_set)
    guest_perm_n = max((profiles[l]["permitted_n"] for l in guest_labels), default=0)
    guest_sensitive = sorted({e for l in guest_labels for e in profiles[l]["sensitive_permitted"]})
    guest_sensitive_data = sorted({e for l in guest_labels for e in profiles[l]["sensitive_with_data"]})
    n_perm_div = sum(1 for d in divergences if d["permission_divergent"])

    findings = _findings(labels, active, profiles, perm_set, data_set, create_set,
                         guest_labels, redundant, rows, len(rows))

    posture = {
        "monotonic": monotonic,
        "guest_enabled": guest_perm_n > 0,
        "guest_permits_n": guest_perm_n,
        "guest_sensitive": guest_sensitive,
        "guest_sensitive_data": guest_sensitive_data,
        "redundant_role_groups": redundant,
        "permission_divergent_entities": n_perm_div,
        "headline": _headline(active, profiles, guest_perm_n, guest_sensitive,
                              guest_sensitive_data, monotonic, redundant, findings),
    }

    return {
        "meta": {
            "base_url": compare.get("base_url"),
            "compare_id": compare.get("id"),
            "identities": labels,
            "entities_compared": len(rows),
            "divergent_entities": len(divergences),
            "permission_divergent_entities": n_perm_div,
            "deep": deep, "probed": probed,
        },
        "role_profiles": role_profiles,
        "pairwise_diffs": pairwise,
        "divergences": divergences,
        "findings": findings,
        "posture": posture,
    }


def _finding(sev, fid, title, detail, entities=None, identities=None):
    return {"id": fid, "severity": sev, "title": title, "detail": detail,
            "entities": entities or [], "identities": identities or []}


def _findings(labels, active, profiles, perm_set, data_set, create_set, guest_labels, redundant, rows, n_entities):
    out = []

    # anonymous / guest over-permission (escalate if data is actually exposed)
    for l in guest_labels:
        p = profiles[l]
        if p["sensitive_with_data"]:
            out.append(_finding("high", "anon-overreach",
                                 f"Anonymous/guest reads sensitive data as '{l}'",
                                 "guest session returns rows from identity/PII entities: "
                                 + ", ".join(p["sensitive_with_data"]),
                                 p["sensitive_with_data"], [l]))
        elif p["sensitive_permitted"]:
            out.append(_finding("medium", "anon-overreach",
                                 f"Anonymous/guest is granted read on sensitive entities as '{l}'",
                                 "guest passes the read rule (currently 0 rows) on: "
                                 + ", ".join(p["sensitive_permitted"]),
                                 p["sensitive_permitted"], [l]))
        elif p["permitted_n"]:
            out.append(_finding("low", "anon-read",
                                 f"Anonymous/guest is granted read on {p['permitted_n']} entities",
                                 "guest passes the read rule on: " + ", ".join(p["permitted"][:12])
                                 + (" …" if p["permitted_n"] > 12 else ""),
                                 p["permitted"], [l]))

    # credential exposure — stored auth material a role is granted (worse if populated)
    cred_perm: dict[str, list] = {}
    cred_data: dict[str, list] = {}
    for r in rows:
        ent = r.get("entity")
        if not _is_credential(ent):
            continue
        pby = [l for l in labels if _permitted(_cell(r, l))]
        dby = [l for l in labels if _has_data(_cell(r, l))]
        if pby:
            cred_perm[ent] = pby
        if dby:
            cred_data[ent] = dby
    if cred_data:
        ents = sorted(cred_data)
        who = sorted({l for v in cred_data.values() for l in v})
        out.append(_finding("high", "credential-exposure",
                             f"Stored credential/auth entities return data ({len(ents)})",
                             "; ".join(f"{e} (read by {', '.join(cred_data[e])})" for e in ents),
                             ents, who))
    elif cred_perm:
        ents = sorted(cred_perm)
        who = sorted({l for v in cred_perm.values() for l in v})
        out.append(_finding("medium", "credential-grant",
                             f"Roles are granted read on credential/auth entities ({len(ents)})",
                             "read rule passes (currently 0 rows) on: "
                             + "; ".join(f"{e} ({', '.join(cred_perm[e])})" for e in ents),
                             ents, who))

    # create / write reach
    for l in active:
        if create_set[l]:
            sens = [e for e in sorted(create_set[l]) if _is_sensitive(e)]
            out.append(_finding("high" if sens else "medium", "create-access",
                                 f"'{l}' has create/write access ({len(create_set[l])} entities)",
                                 "create allowed on: " + ", ".join(sorted(create_set[l])),
                                 sorted(create_set[l]), [l]))

    # non-monotonic PERMISSION — a lower-reach role is granted what a higher-reach role is denied
    for i, hi in enumerate(active):
        for lo in active[i + 1:]:
            anom = sorted(perm_set[lo] - perm_set[hi])
            if anom:
                out.append(_finding("medium", "non-monotonic",
                                     f"'{lo}' is granted read that higher-reach '{hi}' is denied",
                                     "inconsistent access rules — entities: " + ", ".join(anom[:12])
                                     + (" …" if len(anom) > 12 else ""),
                                     anom, [lo, hi]))

    # redundant roles — identical permission grant + create reach (authenticated roles only)
    for grp in redundant:
        out.append(_finding("low", "redundant-roles",
                             f"Identical read permissions: {', '.join(grp)}",
                             f"these roles are granted read on exactly the same entities across the "
                             f"{n_entities} compared — candidates for consolidation, or the comparison "
                             f"needs app-specific entities to tell them apart",
                             [], grp))

    # login coverage gaps
    dead = [l for l in labels if profiles[l]["no_session"]]
    if dead:
        out.append(_finding("info", "no-session",
                            f"No session for {len(dead)} identit{'y' if len(dead) == 1 else 'ies'}",
                            "excluded from the comparison (login failed / cookie rejected): "
                            + ", ".join(dead), [], dead))

    # good-posture note when guest is fully locked
    if guest_labels and all(profiles[l]["permitted_n"] == 0 for l in guest_labels):
        out.append(_finding("info", "guest-locked",
                            "Anonymous access is locked down",
                            "the guest session is denied every compared entity", [], guest_labels))

    out.sort(key=lambda f: SEV_ORDER.get(f["severity"], 9))
    return out


def _redundant_groups(active, perm_set, create_set):
    """Groups of authenticated identities with identical, NON-EMPTY permission + create reach.

    Requiring a non-empty grant avoids two degenerate false positives: an errored/empty
    compare (no rows -> every role's grant is the empty set) and a fully-locked app where
    every compared role is denied everything -> "identical" but not a real redundancy.
    """
    groups: dict[tuple, list] = {}
    for l in active:
        key = (frozenset(perm_set[l]), frozenset(create_set[l]))
        groups.setdefault(key, []).append(l)
    return [sorted(g) for (perm, _create), g in groups.items() if len(g) > 1 and perm]


def _headline(active, profiles, guest_perm_n, guest_sensitive, guest_sensitive_data,
              monotonic, redundant, findings):
    parts = []
    if len(active) >= 2:
        parts.append(f"Permission reach: {' > '.join(active)}.")
    if guest_sensitive_data:
        parts.append(f"Anonymous reads sensitive data ({', '.join(guest_sensitive_data)}).")
    elif guest_sensitive:
        parts.append(f"Anonymous is granted sensitive entities ({', '.join(guest_sensitive)}).")
    elif guest_perm_n:
        parts.append(f"Anonymous is granted {guest_perm_n} entit{'y' if guest_perm_n == 1 else 'ies'}.")
    else:
        parts.append("Anonymous access locked down.")
    parts.append("Permissions form a clean hierarchy." if monotonic
                 else "Permissions do NOT form a clean hierarchy (inconsistent rules).")
    if redundant:
        parts.append("Permission-identical roles: "
                     + "; ".join(" = ".join(g) for g in redundant) + ".")
    highs = sum(1 for f in findings if f["severity"] in ("critical", "high"))
    if highs:
        parts.append(f"{highs} high-severity finding(s).")
    return " ".join(parts)
