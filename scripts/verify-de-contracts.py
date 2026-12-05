#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
# SPDX-License-Identifier: LGPL-2.1-or-later
"""
PR04 + PR07 Declarative DE Contract Closure Gate.

Mechanically validates 4-way conformance across:
  1. catalog/engineering-library.org  (30 modules <-> 10 subdomains <-> Quint/Lean files)
  2. catalog/rule-id-contract.org     (Rule-ID regex, Subdomain/Profile/Prefix/Pathology/DE_MODULE binding)
  3. catalog/org-dossier-contract.org (Contract-locked root props, sections, PR01-PR09 keys, :org-contract block)
  4. Optional `--dossiers <dir>`: every `.org` detection dossier conforms 100% to the Org Contract!
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

PATHOLOGY_CODE = {
    "P1-masking": "P1",
    "P2-misplaced": "P2",
    "P3-over-blocking": "P3",
    "P4-bloat": "P4",
}


def parse_org_blocks(path: Path) -> tuple[dict[str, str], list[tuple[int, str, dict[str, str]]]]:
    """Returns (root_props, [(level, heading, props), ...])."""
    root_props: dict[str, str] = {}
    sections: list[tuple[int, str, dict[str, str]]] = []
    cur_level = 0
    cur_title: str | None = None
    cur_props: dict[str, str] = {}
    in_props = False
    seen_heading = False

    def flush() -> None:
        nonlocal cur_title, cur_props, in_props
        if cur_title is not None:
            sections.append((cur_level, cur_title, dict(cur_props)))
        cur_title = None
        cur_props = {}
        in_props = False

    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        hm = re.match(r"^(\*+)\s+(.*)$", line)
        if hm:
            flush()
            seen_heading = True
            cur_level = len(hm.group(1))
            cur_title = hm.group(2).strip()
        elif line.upper() == ":PROPERTIES:":
            in_props = True
        elif in_props and line.upper() == ":END:":
            in_props = False
        elif in_props and line.startswith(":"):
            pm = re.match(r"^:([A-Za-z0-9_]+):\s*(.*)$", line)
            if pm:
                k, v = pm.group(1).upper(), pm.group(2).strip()
                if not seen_heading:
                    root_props[k] = v
                else:
                    cur_props[k] = v
        elif not seen_heading and line.upper().startswith("#+PROPERTY:"):
            rest = line[len("#+PROPERTY:") :].strip()
            parts = rest.split(None, 1)
            if len(parts) == 2:
                root_props.setdefault(parts[0].upper(), parts[1].strip())
    flush()
    return root_props, sections


def split_csv(val: str) -> list[str]:
    return [x.strip() for x in val.split(",") if x.strip()]


def detect_markdown_in_org(text: str) -> list[str]:
    """Detect Markdown syntax leaking into Org-mode prose (skipping #+begin_src/#+begin_example/:PROPERTIES:)."""
    issues: list[str] = []
    in_block = False
    in_props = False
    seen: set[str] = set()
    for lineno, raw in enumerate(text.splitlines(), start=1):
        low = raw.strip().lower()
        if in_block:
            if low.startswith("#+end_src") or low.startswith("#+end_example") or low.startswith("#+end_verbatim"):
                in_block = False
            continue
        if low.startswith("#+begin_src") or low.startswith("#+begin_example") or low.startswith("#+begin_verbatim"):
            in_block = True
            continue
        if low == ":properties:":
            in_props = True
            continue
        if in_props:
            if low == ":end:":
                in_props = False
            continue
        if low.startswith("#+comment:"):
            continue
        if "fenced" not in seen and re.match(r"^\s*```", raw):
            seen.add("fenced")
            issues.append(f"line {lineno}: MARKDOWN_IN_ORG[fenced-code] — use #+begin_src <lang> ... #+end_src")
        if "heading" not in seen and re.match(r"^\s*#{2,6}\s+[^#]", raw):
            seen.add("heading")
            issues.append(f"line {lineno}: MARKDOWN_IN_ORG[heading] — use Org * / ** / *** headlines")
        if "bold" not in seen and re.search(r"\*\*[^*\n]+\*\*", raw):
            seen.add("bold")
            issues.append(f"line {lineno}: MARKDOWN_IN_ORG[bold] — use Org *bold*")
        if "backtick" not in seen and re.search(r"`[^`\n]+`", raw):
            seen.add("backtick")
            issues.append(f"line {lineno}: MARKDOWN_IN_ORG[backtick-code] — use Org ~code~ or =verbatim=")
        if "link" not in seen and re.search(r"\[[^\]\n]+\]\(https?://[^)\n]+\)", raw):
            seen.add("link")
            issues.append(f"line {lineno}: MARKDOWN_IN_ORG[link] — use Org [[url][label]]")
    return issues


def validate_dossier_file(
    path: Path,
    rules: dict[str, dict[str, str]],
    subdomains: dict[str, dict[str, str]],
    de_modules: dict[str, dict[str, str]],
    req_props: list[str],
    allowed_statuses: set[str],
    req_sections: list[str],
    req_pillars: list[str],
    det_re: re.Pattern[str],
) -> list[str]:
    errs: list[str] = []
    text = path.read_text(encoding="utf-8")
    root_props, sections = parse_org_blocks(path)

    for k in req_props:
        if not root_props.get(k):
            errs.append(f"{path.name}: missing required root property :{k}:")

    if root_props.get("CONTRACT_ID") != "de.detection-dossier.v1":
        errs.append(
            f"{path.name}: :CONTRACT_ID: must be `de.detection-dossier.v1`, got `{root_props.get('CONTRACT_ID', '')}`"
        )
    if root_props.get("CONTRACT_REVISION") != "1":
        errs.append(
            f"{path.name}: :CONTRACT_REVISION: must be `1`, got `{root_props.get('CONTRACT_REVISION', '')}`"
        )

    det_id = root_props.get("DETECTION_ID", "")
    if det_id and not det_re.match(det_id):
        errs.append(f"{path.name}: :DETECTION_ID: `{det_id}` does not match {det_re.pattern}")

    status = root_props.get("STATUS", "")
    if status and status not in allowed_statuses:
        errs.append(f"{path.name}: invalid :STATUS: `{status}`")

    rid = root_props.get("RULE_ID", "")
    if rid not in rules:
        errs.append(f"{path.name}: unregistered :RULE_ID: `{rid}` (must be declared in rule-id-contract.org)")
    else:
        r = rules[rid]
        if root_props.get("SUBDOMAIN") != r["SUBDOMAIN"]:
            errs.append(
                f"{path.name}: :SUBDOMAIN: `{root_props.get('SUBDOMAIN')}` mismatches rule `{rid}` (`{r['SUBDOMAIN']}`)"
            )
        if root_props.get("PROFILE") != r["PROFILE"]:
            errs.append(
                f"{path.name}: :PROFILE: `{root_props.get('PROFILE')}` mismatches rule `{rid}` (`{r['PROFILE']}`)"
            )
        if root_props.get("PATHOLOGY") != r["PATHOLOGY"]:
            errs.append(
                f"{path.name}: :PATHOLOGY: `{root_props.get('PATHOLOGY')}` mismatches rule `{rid}` (`{r['PATHOLOGY']}`)"
            )

    sub = root_props.get("SUBDOMAIN", "")
    if sub and sub not in subdomains:
        errs.append(f"{path.name}: unknown :SUBDOMAIN: `{sub}`")

    for mod in split_csv(root_props.get("DE_MODULE", "")):
        if mod not in de_modules:
            errs.append(f"{path.name}: unknown :DE_MODULE: `{mod}`")

    headings = [t.lower() for lvl, t, _ in sections if lvl == 1]
    for req_sec in req_sections:
        if not any(req_sec.lower() in h for h in headings):
            errs.append(f"{path.name}: missing required top-level Org section `* {req_sec}`")

    if "#+begin_src" not in text.lower():
        errs.append(f"{path.name}: missing grounded `#+begin_src` code block")

    for p in req_pillars:
        if not re.search(rf"\b{re.escape(p)}\b", text):
            errs.append(f"{path.name}: missing Nine-Pillar checklist item `{p}`")

    for md_err in detect_markdown_in_org(text):
        errs.append(f"{path.name}: {md_err}")

    return errs


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dossiers", type=Path, default=None, help="Optional directory of `.org` detection dossiers")
    args = ap.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    eng_cat = repo_root / "catalog" / "engineering-library.org"
    rule_cat = repo_root / "catalog" / "rule-id-contract.org"
    dossier_cat = repo_root / "catalog" / "org-dossier-contract.org"

    errors: list[str] = []

    # 1. Load engineering-library.org modules
    _, eng_secs = parse_org_blocks(eng_cat)
    de_modules: dict[str, dict[str, str]] = {}
    for _, _, p in eng_secs:
        m = p.get("DE_MODULE")
        if m:
            de_modules[m] = p

    # 2. Validate rule-id-contract.org
    rule_root, rule_secs = parse_org_blocks(rule_cat)
    if rule_root.get("CONTRACT_ID") != "de.rule-id-contract.v1":
        errors.append("rule-id-contract.org: missing root :CONTRACT_ID: de.rule-id-contract.v1")
    rule_text = rule_cat.read_text(encoding="utf-8")
    if "#+begin_src scheme :org-contract" not in rule_text:
        errors.append("rule-id-contract.org: missing `#+begin_src scheme :org-contract` block")

    rule_re = re.compile(r"^[A-Z]{3,5}-P[1-4]-[A-Z0-9]+(-[A-Z0-9]+)*$")
    det_re = re.compile(r"^DET-[0-9]{4}-[0-9]{3,}$")
    subdomains: dict[str, dict[str, str]] = {}
    rules: dict[str, dict[str, str]] = {}

    for _, title, p in rule_secs:
        kind = p.get("ENTRY_KIND", "")
        if kind == "subdomain-profile":
            sub = p.get("SUBDOMAIN", "")
            if not sub:
                errors.append(f"rule-id-contract.org ({title}): missing :SUBDOMAIN:")
            elif sub in subdomains:
                errors.append(f"rule-id-contract.org: duplicate subdomain `{sub}`")
            else:
                subdomains[sub] = p
        elif kind == "rule-id":
            rid = p.get("RULE_ID", "")
            if not rule_re.match(rid):
                errors.append(f"rule-id-contract.org: rule `{rid}` violates regex {rule_re.pattern}")
            if rid in rules:
                errors.append(f"rule-id-contract.org: duplicate rule `{rid}`")
            else:
                rules[rid] = p

    # Cross-check every DE module's subdomain exists in subdomain-profile registry
    for mid, mp in de_modules.items():
        if mp.get("SUBDOMAIN") not in subdomains:
            errors.append(f"engineering-library.org: module `{mid}` has unregistered subdomain `{mp.get('SUBDOMAIN')}`")

    # Cross-check every Rule-ID against subdomain prefix, profile, pathology, and DE module
    for rid, rp in rules.items():
        sub = rp.get("SUBDOMAIN", "")
        if sub not in subdomains:
            errors.append(f"rule-id-contract.org: rule `{rid}` references unknown subdomain `{sub}`")
            continue
        sp = subdomains[sub]
        exp_prefix = sp.get("RULE_PREFIX", "")
        exp_profile = sp.get("PROFILE", "")
        allowed_pathols = set(split_csv(sp.get("ALLOWED_PATHOLOGIES", "")))
        pathol = rp.get("PATHOLOGY", "")
        pcode = PATHOLOGY_CODE.get(pathol, "")

        if not rid.startswith(f"{exp_prefix}-{pcode}-"):
            errors.append(
                f"rule-id-contract.org: rule `{rid}` must start with `{exp_prefix}-{pcode}-` for subdomain `{sub}` + `{pathol}`"
            )
        if rp.get("PROFILE") != exp_profile:
            errors.append(
                f"rule-id-contract.org: rule `{rid}` profile `{rp.get('PROFILE')}` != `{exp_profile}`"
            )
        if pathol not in allowed_pathols:
            errors.append(
                f"rule-id-contract.org: rule `{rid}` pathology `{pathol}` not allowed for `{sub}` ({sorted(allowed_pathols)})"
            )
        dmod = rp.get("DE_MODULE", "")
        if dmod not in de_modules:
            errors.append(f"rule-id-contract.org: rule `{rid}` references unknown DE module `{dmod}`")
        elif de_modules[dmod].get("SUBDOMAIN") != sub:
            errors.append(
                f"rule-id-contract.org: rule `{rid}` subdomain `{sub}` != module `{dmod}` subdomain `{de_modules[dmod].get('SUBDOMAIN')}`"
            )

    # 3. Validate org-dossier-contract.org
    dos_root, dos_secs = parse_org_blocks(dossier_cat)
    dos_text = dossier_cat.read_text(encoding="utf-8")
    if dos_root.get("CONTRACT_ID") != "de.detection-dossier-contract.v1":
        errors.append("org-dossier-contract.org: missing root :CONTRACT_ID: de.detection-dossier-contract.v1")
    if "#+begin_src scheme :org-contract" not in dos_text:
        errors.append("org-dossier-contract.org: missing `#+begin_src scheme :org-contract` block")

    req_props: list[str] = []
    allowed_statuses: set[str] = set()
    req_sections: list[str] = []
    req_pillars: list[str] = []
    for _, _, p in dos_secs:
        if p.get("REQUIRED_ROOT_PROPS"):
            req_props = split_csv(p["REQUIRED_ROOT_PROPS"])
        if p.get("ALLOWED_STATUSES"):
            allowed_statuses = set(split_csv(p["ALLOWED_STATUSES"]))
        if p.get("REQUIRED_SECTIONS"):
            req_sections = split_csv(p["REQUIRED_SECTIONS"])
        if p.get("REQUIRED_PILLARS"):
            req_pillars = split_csv(p["REQUIRED_PILLARS"])

    if not req_props or not req_sections or len(req_pillars) != 9:
        errors.append("org-dossier-contract.org: incomplete required properties/sections/PR01-PR09 declarations")

    # 3b. Anti-pollution gate: keep DE a pure reusable formal library (no target scan cases or DET-* dossiers).
    # Instance dossiers MUST live outside DE under $AITIA_CASE_CACHE_DIR (default ~/.cache/aitia/cases/<case>/dossiers)
    # or in a dedicated external audit-cases repository.
    forbidden_cases_dir = repo_root / "docs" / "20-29-cases"
    if forbidden_cases_dir.exists():
        errors.append(
            "ANTI_POLLUTION: `docs/20-29-cases/` is forbidden inside the DE library repo; "
            "store audit cases externally under $AITIA_CASE_CACHE_DIR (~/.cache/aitia/cases/<case>/) "
            "or a dedicated cases repo"
        )

    skip_dirs = {".git", ".lake", ".gerbil", "node_modules", "target", ".devenv", ".direnv", "__pycache__"}
    det_file_re = re.compile(r"^DET-[0-9]{4}-[0-9]{3,}.*\.org$")
    for cur_root, dirs, files in os.walk(repo_root):
        dirs[:] = sorted(d for d in dirs if d not in skip_dirs)
        cur_path = Path(cur_root)
        for fname in sorted(files):
            if not fname.endswith(".org"):
                continue
            fpath = cur_path / fname
            rel = fpath.relative_to(repo_root)
            if det_file_re.match(fname):
                errors.append(
                    f"ANTI_POLLUTION: detection dossier `{rel}` must not live inside the DE library repo "
                    "(move to $AITIA_CASE_CACHE_DIR/<case>/dossiers/ or an external cases repo)"
                )
                continue
            head = fpath.read_text(encoding="utf-8", errors="ignore")[:1024]
            if re.search(r"^\s*:CONTRACT_ID:\s*de\.detection-dossier\.v1\s*$", head, re.M):
                errors.append(
                    f"ANTI_POLLUTION: `{rel}` declares instance `:CONTRACT_ID: de.detection-dossier.v1` "
                    "inside the DE library repo (store outside DE and validate via `--dossiers <external-dir>`)"
                )

    # 4. Optional external dossier validation
    dossiers_checked = 0
    if args.dossiers is not None:
        resolved_root = repo_root.resolve()
        resolved_dossiers = args.dossiers.expanduser().resolve()
        try:
            resolved_dossiers.relative_to(resolved_root)
            errors.append(
                f"ANTI_POLLUTION: --dossiers `{args.dossiers}` resolves inside the DE library repo; "
                "pass an external cache or cases-repo path (e.g. ~/.cache/aitia/cases/<case>/dossiers)"
            )
        except ValueError:
            if not resolved_dossiers.is_dir():
                errors.append(f"--dossiers path `{args.dossiers}` does not exist or is not a directory")
            else:
                for f in sorted(resolved_dossiers.glob("*.org")):
                    dossiers_checked += 1
                    errors.extend(
                        validate_dossier_file(
                            f, rules, subdomains, de_modules, req_props, allowed_statuses, req_sections, req_pillars, det_re
                        )
                    )

    if errors:
        print(f"DE_CONTRACTS_FAILED ({len(errors)} errors):", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1

    print(
        f"DE_CONTRACTS_OK: subdomains={len(subdomains)} de_modules={len(de_modules)} "
        f"registered_rules={len(rules)} dossier_req_props={len(req_props)} "
        f"dossier_req_sections={len(req_sections)} pillars={len(req_pillars)} "
        f"dossiers_certified={dossiers_checked}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
