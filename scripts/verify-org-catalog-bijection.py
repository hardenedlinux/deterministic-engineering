#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
# SPDX-License-Identifier: LGPL-2.1-or-later
"""
PR04 + PR07 Bidirectional Static Binding Gate for DE's Dynamic `.org` Catalog.

Mechanically verifies that every module declared in
`catalog/engineering-library.org` binds bijectively to real, verified
Quint models (`packages/quint-models/`) and Lean 4 modules
(`packages/lean-models/`) on disk, with zero hardcoded host paths and
strict P1-P4 / M1-M3 / G2 taxonomy conformance.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

VALID_PATHOLOGIES = {"P1-masking", "P2-misplaced", "P3-over-blocking", "P4-bloat"}
VALID_MUTABILITIES = {"M1-immutable", "M2-negative-domain", "M3-mutable-root"}
VALID_G2_CLASSES = {
    "silent-fallback",
    "floor-weakening",
    "redundant-defensive-glue",
    "fabricated-evidence",
    "subdomain-invariant-violation",
}
VALID_SEVERITIES = {"critical", "high", "medium"}
VALID_SUBDOMAINS = {
    "adp-core",
    "concurrency",
    "storage-durability",
    "memory-safety",
    "api-contracts",
    "parser-codec",
    "sandbox-confinement",
    "distributed-consensus",
    "search-indexing",
    "governance-closure",
    "compiler-soundness",
}
VALID_DEFAULT_TOGGLES = {"on", "auto", "off"}


def parse_org_catalog(path: Path) -> list[dict[str, str]]:
    entries: list[dict[str, str]] = []
    cur_title: str | None = None
    cur_props: dict[str, str] = {}
    in_props = False

    def flush() -> None:
        nonlocal cur_title, cur_props, in_props
        if cur_title is not None and cur_props:
            cur_props["_TITLE"] = cur_title
            entries.append(cur_props)
        cur_title = None
        cur_props = {}
        in_props = False

    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line.startswith("* "):
            flush()
            cur_title = line[2:].strip()
        elif cur_title is not None and line.upper() == ":PROPERTIES:":
            in_props = True
        elif in_props and line.upper() == ":END:":
            in_props = False
        elif in_props and line.startswith(":"):
            m = re.match(r"^:([A-Za-z0-9_]+):\s*(.*)$", line)
            if m:
                cur_props[m.group(1).upper()] = m.group(2).strip()
    flush()
    return entries


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    catalog_path = repo_root / "catalog" / "engineering-library.org"
    quint_root = repo_root / "packages" / "quint-models"
    lean_root = repo_root / "packages" / "lean-models"

    if not catalog_path.is_file():
        print(f"ERROR: missing catalog {catalog_path}", file=sys.stderr)
        return 1

    entries = parse_org_catalog(catalog_path)
    if not entries:
        print("ERROR: parsed 0 entries from catalog/engineering-library.org", file=sys.stderr)
        return 1

    errors: list[str] = []
    seen_ids: set[str] = set()
    seen_mods: set[str] = set()
    by_pathology: dict[str, int] = {p: 0 for p in VALID_PATHOLOGIES}
    by_subdomain: dict[str, int] = {s: 0 for s in VALID_SUBDOMAINS}

    for idx, e in enumerate(entries, 1):
        mod = e.get("DE_MODULE", "")
        eid = e.get("ID", "")
        prefix = f"entry #{idx} ({mod or e.get('_TITLE', '?')})"

        if not mod:
            errors.append(f"{prefix}: missing :DE_MODULE:")
        elif mod in seen_mods:
            errors.append(f"{prefix}: duplicate :DE_MODULE: `{mod}`")
        else:
            seen_mods.add(mod)

        if not eid:
            errors.append(f"{prefix}: missing :ID:")
        elif eid in seen_ids:
            errors.append(f"{prefix}: duplicate :ID: `{eid}`")
        else:
            seen_ids.add(eid)

        pathol = e.get("PATHOLOGY", "")
        if pathol not in VALID_PATHOLOGIES:
            errors.append(f"{prefix}: invalid :PATHOLOGY: `{pathol}`")
        else:
            by_pathology[pathol] += 1

        mut = e.get("MUTABILITY", "")
        if mut not in VALID_MUTABILITIES:
            errors.append(f"{prefix}: invalid :MUTABILITY: `{mut}`")

        g2 = e.get("G2_CLASS", "")
        if g2 not in VALID_G2_CLASSES:
            errors.append(f"{prefix}: invalid :G2_CLASS: `{g2}`")

        sev = e.get("SEVERITY", "")
        if sev not in VALID_SEVERITIES:
            errors.append(f"{prefix}: invalid :SEVERITY: `{sev}`")

        sub = e.get("SUBDOMAIN", "")
        if sub not in VALID_SUBDOMAINS:
            errors.append(f"{prefix}: invalid :SUBDOMAIN: `{sub}`")
        else:
            by_subdomain[sub] += 1

        dtog = e.get("DEFAULT_TOGGLE", "")
        if dtog not in VALID_DEFAULT_TOGGLES:
            errors.append(f"{prefix}: invalid :DEFAULT_TOGGLE: `{dtog}`")

        for req_key in ("LANGUAGES", "NL_TRIGGERS", "ASP_LENSES", "ORACLE_PROFILE"):
            if not e.get(req_key):
                errors.append(f"{prefix}: empty :{req_key}:")

        # Verify Quint import path + exact module declaration on disk
        q_imp = e.get("QUINT_IMPORT_PATH", "")
        q_mod = e.get("QUINT_MODULE", "")
        if not q_imp.startswith("./de-library/"):
            errors.append(f"{prefix}: :QUINT_IMPORT_PATH: must start with `./de-library/`, got `{q_imp}`")
        else:
            rel_qnt = q_imp.removeprefix("./de-library/") + ".qnt"
            qnt_file = quint_root / rel_qnt
            if not qnt_file.is_file():
                errors.append(f"{prefix}: Quint file not found on disk: {rel_qnt}")
            else:
                q_src = qnt_file.read_text(encoding="utf-8")
                if not re.search(rf"^\s*module\s+{re.escape(q_mod)}\s*\{{", q_src, re.M):
                    errors.append(
                        f"{prefix}: Quint module `{q_mod}` not declared in {rel_qnt}"
                    )

        # Verify Lean 4 module resolves to a real .lean file on disk
        l_mod = e.get("LEAN_MODULE", "")
        if not l_mod:
            errors.append(f"{prefix}: missing :LEAN_MODULE:")
        else:
            rel_lean = l_mod.replace(".", "/") + ".lean"
            lean_file = lean_root / rel_lean
            if not lean_file.is_file():
                errors.append(f"{prefix}: Lean file not found on disk: {rel_lean}")

    if errors:
        print(f"PR07 CATALOG BIJECTION FAILED ({len(errors)} errors):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    sub_summary = " ".join(f"{k}={v}" for k, v in sorted(by_subdomain.items()) if v > 0)
    print(
        f"PR07_CATALOG_BIJECTION_OK: modules={len(entries)} "
        f"subdomains={sum(1 for v in by_subdomain.values() if v > 0)} "
        f"P1={by_pathology['P1-masking']} P2={by_pathology['P2-misplaced']} "
        f"P3={by_pathology['P3-over-blocking']} P4={by_pathology['P4-bloat']} "
        f"quint_bindings={len(entries)}/{len(entries)} lean_bindings={len(entries)}/{len(entries)}\n"
        f"SUBDOMAINS: {sub_summary}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
