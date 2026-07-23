"""MendixScope — Excel (.xlsx) report builders.

Entity read-access maps and identity-comparison matrices, exported for offline
audit review / evidence attachment.

MendixScope — a ReactiveZero security tool.
Copyright (c) 2026 ReactiveZero (https://reactivezero.com). MIT License.
"""
from __future__ import annotations

import io
import re

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill
from openpyxl.utils import get_column_letter

from .compare_report import build_compare_report

HEADER_FILL = PatternFill("solid", fgColor="1A212C")
HEADER_FONT = Font(bold=True, color="FFFFFF")
FILLS = {
    "read": PatternFill("solid", fgColor="C6EFCE"),
    "over-broad": PatternFill("solid", fgColor="FFC7CE"),
    "empty": PatternFill("solid", fgColor="F2F2F2"),
    "denied": PatternFill("solid", fgColor="F2F2F2"),
    "no-session": PatternFill("solid", fgColor="FFEB9C"),
}
SEV_FILL = {
    "critical": PatternFill("solid", fgColor="C00000"),
    "high": PatternFill("solid", fgColor="FFC7CE"),
    "medium": PatternFill("solid", fgColor="FFEB9C"),
    "low": PatternFill("solid", fgColor="DDEBF7"),
    "info": PatternFill("solid", fgColor="F2F2F2"),
}
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _access_key(access) -> str:
    a = str(access or "").lower()
    if a.startswith("over"):
        return "over-broad"
    if a.startswith("read"):
        return "read"
    if a == "empty":
        return "empty"
    if a == "no-session":
        return "no-session"
    return "denied"


def _cell_sig(cell: dict) -> tuple:
    """Access signature used for divergence: read label + create-access (if probed)."""
    return (cell.get("access"), cell.get("create"))


def _cell_text(cell: dict) -> str:
    acc, cnt = cell.get("access"), cell.get("count")
    txt = f"{acc}({cnt})" if cnt is not None else (acc or "")
    cr = cell.get("create")
    if cr == "allowed":
        txt += " +create"
    elif cr == "denied":
        txt += " -create"
    if cell.get("attrs") is not None:
        txt += f" · {len(cell['attrs'])} attr"
    return txt


def _row_differs(res: dict, labels: list) -> bool:
    sigs = {_cell_sig(res.get(l) or {}) for l in labels if (res.get(l) or {}).get("access") not in (None, "no-session")}
    return len(sigs) > 1


def _sheet_name(name: str, used: set[str]) -> str:
    n = re.sub(r"[\[\]:*?/\\]", "_", name)[:31] or "Sheet"
    base, i = n, 1
    while n in used:
        i += 1
        suffix = f"_{i}"
        n = base[:31 - len(suffix)] + suffix
    used.add(n)
    return n


def _autosize(ws, max_width=60):
    for col in ws.columns:
        length = max((len(str(c.value)) for c in col if c.value is not None), default=8)
        ws.column_dimensions[get_column_letter(col[0].column)].width = min(max(length + 2, 10), max_width)


def _header_row(ws, values):
    ws.append(values)
    for cell in ws[1]:
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL


def build_entities_workbook(scan: dict) -> io.BytesIO:
    """One workbook: an Entities summary sheet + one sheet per extracted entity's sample rows."""
    result = scan.get("result") or {}
    entities = result.get("entities") or []
    extracted = result.get("extracted") or []

    wb = Workbook()
    ws = wb.active
    ws.title = "Entities"
    _header_row(ws, ["Entity", "Count", "Access"])
    for e in entities:
        ws.append([e.get("entity"), e.get("count"), str(e.get("access"))])
        fill = FILLS.get(_access_key(e.get("access")))
        if fill:
            ws.cell(row=ws.max_row, column=3).fill = fill
    ws.freeze_panes = "A2"
    _autosize(ws)

    used = {"Entities"}
    for x in extracted:
        rows = x.get("rows") or []
        if not rows:
            continue
        cols = sorted({k for r in rows for k in r.keys()})
        sh = wb.create_sheet(_sheet_name(x.get("entity", "data"), used))
        _header_row(sh, cols)
        for r in rows:
            sh.append([str(r[c]) if isinstance(r.get(c), (dict, list)) else r.get(c) for c in cols])
        sh.freeze_panes = "A2"
        _autosize(sh)

    meta = wb.create_sheet("Scan info")
    for k, v in (("Target", scan.get("base_url")), ("Auth", scan.get("auth")),
                 ("Scan ID", scan.get("id")), ("Started", scan.get("started")),
                 ("Findings", scan.get("findings_n"))):
        meta.append([k, v])
    _autosize(meta)

    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)
    return buf


def _fmt_epoch(v):
    try:
        import datetime as _dt
        return _dt.datetime.fromtimestamp(float(v)).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return v


def build_scan_report_workbook(scan: dict) -> io.BytesIO:
    """One workbook covering the whole assessment: summary, findings, entities,
    attack surface, services, deeplinks and security headers — for evidence/handover."""
    result = scan.get("result") or {}
    findings = sorted((result.get("findings") or []),
                      key=lambda f: SEV_ORDER.get(f.get("severity"), 9))
    entities = result.get("entities") or []
    services = result.get("services") or {}
    fp = result.get("fingerprint") or {}
    dbg = result.get("debugger") or {}

    wb = Workbook()

    # --- Summary ---
    ws = wb.active
    ws.title = "Summary"
    sev_counts = {}
    for f in findings:
        sev_counts[f.get("severity")] = sev_counts.get(f.get("severity"), 0) + 1
    readable = [e for e in entities if str(e.get("access", "")).startswith(("READ", "OVER"))]
    _header_row(ws, ["MendixScope assessment", ""])
    summary_rows = [
        ("Target", scan.get("base_url")),
        ("Auth", scan.get("auth")),
        ("Scan ID", scan.get("id")),
        ("Status", scan.get("status")),
        ("Started", _fmt_epoch(scan.get("started"))),
        ("Finished", _fmt_epoch(scan.get("finished"))),
        ("Mendix fingerprinted", fp.get("is_mendix")),
        ("Server", fp.get("server")),
        ("", ""),
        ("Findings — critical", sev_counts.get("critical", 0)),
        ("Findings — high", sev_counts.get("high", 0)),
        ("Findings — medium", sev_counts.get("medium", 0)),
        ("Findings — low", sev_counts.get("low", 0)),
        ("Findings — info", sev_counts.get("info", 0)),
        ("", ""),
        ("Readable entities", len(readable)),
        ("Service hits", len(services.get("hits") or [])),
        ("WSDLs readable", len(services.get("wsdl") or [])),
        ("Deeplinks", len(result.get("deeplinks") or [])),
        ("/debugger/ mounted", dbg.get("enabled")),
        ("Debugger password recovered", dbg.get("password")),
    ]
    for k, v in summary_rows:
        ws.append([k, "" if v is None else v])
    _autosize(ws)

    # --- Findings ---
    fs = wb.create_sheet("Findings")
    _header_row(fs, ["Severity", "Title", "Detail", "Section"])
    for f in findings:
        fs.append([f.get("severity"), f.get("title"), f.get("detail"), f.get("section")])
        fill = SEV_FILL.get(f.get("severity"))
        if fill:
            fs.cell(row=fs.max_row, column=1).fill = fill
    if not findings:
        fs.append(["info", "No findings recorded", "", ""])
    fs.freeze_panes = "A2"
    _autosize(fs)

    # --- Entities ---
    es = wb.create_sheet("Entities")
    _header_row(es, ["Entity", "Count", "Access"])
    for e in entities:
        es.append([e.get("entity"), e.get("count"), str(e.get("access"))])
        fill = FILLS.get(_access_key(e.get("access")))
        if fill:
            es.cell(row=es.max_row, column=3).fill = fill
    es.freeze_panes = "A2"
    _autosize(es)

    # --- Attack surface (handlers + exposed files) ---
    surf = wb.create_sheet("Attack surface")
    _header_row(surf, ["Kind", "Path", "Code", "State"])
    for h in (result.get("handlers") or []):
        surf.append(["handler", h.get("path"), h.get("code"), h.get("state")])
    for frow in (result.get("files") or []):
        if frow.get("code") == 200:
            surf.append(["exposed file", frow.get("path"), frow.get("code"), "served (200)"])
    surf.freeze_panes = "A2"
    _autosize(surf)

    # --- Services ---
    svc = wb.create_sheet("Services")
    _header_row(svc, ["Transport", "URL / base", "Code", "Metadata / detail"])
    for t in (services.get("transports") or []):
        svc.append([t.get("transport"), t.get("base"), t.get("code"), t.get("state")])
    for h in (services.get("hits") or []):
        svc.append([h.get("transport"), h.get("url"), h.get("code"),
                    "$metadata readable" if h.get("metadata") else ""])
    for w in (services.get("wsdl") or []):
        svc.append(["soap", w.get("url"), "", f"{len(w.get('operations') or [])} ops: "
                    + ", ".join((w.get("operations") or [])[:12])])
    svc.freeze_panes = "A2"
    _autosize(svc)

    # --- Deeplinks ---
    dls = result.get("deeplinks") or []
    if dls:
        dl = wb.create_sheet("Deeplinks")
        _header_row(dl, ["Name", "Allow guests", "Microflow", "Index page", "/link/ code"])
        for d in dls:
            dl.append([d.get("name"), d.get("allow_guests"), d.get("microflow"),
                       d.get("index_page"), d.get("code")])
        dl.freeze_panes = "A2"
        _autosize(dl)

    # --- Security headers ---
    headers = result.get("headers") or {}
    if headers:
        hs = wb.create_sheet("Security headers")
        _header_row(hs, ["Path", "Present", "Missing"])
        for path, hd in headers.items():
            hs.append([path, ", ".join((hd.get("present") or {}).keys()),
                       ", ".join(hd.get("missing") or [])])
        hs.freeze_panes = "A2"
        _autosize(hs)

    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)
    return buf


def build_compare_workbook(compare: dict) -> io.BytesIO:
    """Entity x identity access matrix, with rows where access diverges across identities flagged."""
    result = compare.get("result") or {}
    identities = result.get("identities") or compare.get("identities") or []
    rows = result.get("rows") or []
    labels = [i.get("label") for i in identities]

    wb = Workbook()
    ws = wb.active
    ws.title = "Access matrix"
    _header_row(ws, ["Entity", "Differs?"] + labels)

    for r in rows:
        res = r.get("results") or {}
        differs = _row_differs(res, labels)
        line = [r.get("entity"), "YES" if differs else ""]
        for l in labels:
            line.append(_cell_text(res.get(l) or {}))
        ws.append(line)
        row_i = ws.max_row
        if differs:
            for col_i in range(1, len(labels) + 3):
                ws.cell(row=row_i, column=col_i).fill = FILLS["no-session"]
        else:
            for col_i, l in enumerate(labels, start=3):
                fill = FILLS.get(_access_key((res.get(l) or {}).get("access")))
                if fill:
                    ws.cell(row=row_i, column=col_i).fill = fill
    ws.freeze_panes = "A2"
    _autosize(ws)

    # --- Divergences: only the rows where access differs across identities ---
    div = wb.create_sheet("Divergences")
    _header_row(div, ["Entity"] + labels)
    n_div = 0
    for r in rows:
        res = r.get("results") or {}
        if not _row_differs(res, labels):
            continue
        n_div += 1
        line = [r.get("entity")] + [_cell_text(res.get(l) or {}) for l in labels]
        div.append(line)
        row_i = div.max_row
        for col_i, l in enumerate(labels, start=2):
            fill = FILLS.get(_access_key((res.get(l) or {}).get("access")))
            if fill:
                div.cell(row=row_i, column=col_i).fill = fill
    if not n_div:
        div.append(["No access divergence across identities"])
    div.freeze_panes = "A2"
    _autosize(div)

    # --- Attributes: per-identity readable attribute sets (only if deep mode ran) ---
    has_attrs = any((c or {}).get("attrs") is not None
                    for r in rows for c in (r.get("results") or {}).values())
    if has_attrs:
        at = wb.create_sheet("Attributes")
        _header_row(at, ["Entity", "Identity", "Readable attributes"])
        for r in rows:
            res = r.get("results") or {}
            for l in labels:
                cell = res.get(l) or {}
                if cell.get("attrs") is not None:
                    at.append([r.get("entity"), l, ", ".join(cell["attrs"]) or "(none)"])
        at.freeze_panes = "A2"
        _autosize(at)

    # --- Role-difference report sheets (per-role reach, pairwise deltas, findings) --- #
    report = build_compare_report(compare)
    _add_report_sheets(wb, report)

    meta = wb.create_sheet("Compare info")
    posture = report.get("posture") or {}
    sev_counts = {}
    for f in report.get("findings") or []:
        sev_counts[f["severity"]] = sev_counts.get(f["severity"], 0) + 1
    for k, v in (("Target", compare.get("base_url")), ("Compare ID", compare.get("id")),
                 ("Identities", ", ".join(labels)),
                 ("Entities compared", len(rows)), ("Divergent entities", n_div),
                 ("Started", _fmt_epoch(compare.get("started"))),
                 ("", ""),
                 ("Summary", posture.get("headline")),
                 ("Clean permission hierarchy", posture.get("monotonic")),
                 ("Anonymous entities granted", posture.get("guest_permits_n")),
                 ("Anonymous reads sensitive data", ", ".join(posture.get("guest_sensitive_data") or []) or "none"),
                 ("Permission-divergent entities", posture.get("permission_divergent_entities")),
                 ("Findings — high+", sev_counts.get("critical", 0) + sev_counts.get("high", 0))):
        meta.append([k, "" if v is None else v])
    _autosize(meta)

    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)
    return buf


def _cap(items, n=30):
    items = list(items or [])
    if len(items) <= n:
        return ", ".join(items)
    return ", ".join(items[:n]) + f" … (+{len(items) - n} more)"


def _add_report_sheets(wb, report: dict):
    """Role summary, pairwise Role differences, and a Findings sheet from build_compare_report."""
    # --- Role summary --- #
    rs = wb.create_sheet("Role summary")
    _header_row(rs, ["Rank", "Identity", "Username", "Permitted (read rule)", "With data",
                     "Empty", "Denied", "Total objects", "Sensitive granted", "Create",
                     "Exclusive", "Session"])
    for p in report.get("role_profiles") or []:
        rs.append([p["rank"] + 1, p["label"], p.get("username") or "(guest)",
                   p["permitted_n"], p["with_data_n"], p["empty_n"], p["denied_n"],
                   p["total_objects"], len(p["sensitive_permitted"]), len(p["create"]),
                   len(p["exclusive"]), "no session" if p["no_session"] else "ok"])
    rs.freeze_panes = "A2"
    _autosize(rs)

    # --- Role differences (pairwise permission grants) --- #
    rd = wb.create_sheet("Role differences")
    _header_row(rd, ["Role A", "Role B", "Permission identical?", "A granted (B denied)",
                     "…sensitive", "B granted (A denied)", "…sensitive",
                     "Data-only diff (same grant)", "Shared grants"])
    for pw in report.get("pairwise_diffs") or []:
        data_only = _cap(sorted(set(pw.get("data_only_a") or []) | set(pw.get("data_only_b") or [])))
        rd.append([pw["a"], pw["b"], "identical" if pw.get("permission_identical") else "differs",
                   _cap(pw["a_only"]), _cap(pw["a_only_sensitive"]),
                   _cap(pw["b_only"]), _cap(pw["b_only_sensitive"]),
                   data_only, pw.get("shared_permitted")])
    if not (report.get("pairwise_diffs")):
        rd.append(["(identities have identical permission reach)"])
    rd.freeze_panes = "A2"
    _autosize(rd)

    # --- Findings --- #
    fs = wb.create_sheet("Report findings")
    _header_row(fs, ["Severity", "Finding", "Detail", "Entities", "Identities"])
    for f in report.get("findings") or []:
        fs.append([f["severity"], f["title"], f["detail"],
                   _cap(f.get("entities")), ", ".join(f.get("identities") or [])])
        fill = SEV_FILL.get(f["severity"])
        if fill:
            fs.cell(row=fs.max_row, column=1).fill = fill
    if not (report.get("findings")):
        fs.append(["info", "No findings", "", "", ""])
    fs.freeze_panes = "A2"
    _autosize(fs)
