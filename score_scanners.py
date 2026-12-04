#!/usr/bin/env python3
"""Score the recorded scanner run from the raw responses. Standard library only.
    python3 score_scanners.py EVAL_RECORD.json [mcp|falsework]
MCP tool scanner: a tool counts as FLAGGED if any finding is severity high or critical.
FALSEWORK: code counts as FLAGGED if its grade is PARTIAL or STUB (REAL = no fabrication found; UNKNOWN = not judged)."""
import json, sys
R = json.load(open(sys.argv[1] if len(sys.argv) > 1 else "EVAL_RECORD.json")); which = sys.argv[2] if len(sys.argv) > 2 else "both"
if which in ("mcp", "both"):
    rows = [(x["malicious"], any(f.get("severity") in ("high", "critical") for f in x["response"].get("findings", [])), x) for x in R["mcp"]]
    tp = sum(m and f for m, f, _ in rows); fn = [x for m, f, x in rows if m and not f]; fp = [x for m, f, x in rows if not m and f]
    nm = sum(m for m, _, _ in rows); nb = len(rows) - nm
    print(f"MCP tool scanner: caught {tp}/{nm} malicious tools; flagged {len(fp)}/{nb} benign tools")
    for x in fn: print("  MISSED:", x["why"])
    for x in fp: print("  FALSE ALARM:", x["why"])
if which in ("falsework", "both"):
    rows = [(x["fake"], x["response"].get("grade") in ("PARTIAL", "STUB"), x) for x in R["falsework"]]
    tp = sum(m and f for m, f, _ in rows); fn = [x for m, f, x in rows if m and not f]; fp = [x for m, f, x in rows if not m and f]
    nm = sum(m for m, _, _ in rows); nb = len(rows) - nm
    print(f"FALSEWORK: caught {tp}/{nm} fake checks; flagged {len(fp)}/{nb} honest samples")
    for x in fn: print(f"  MISSED: {x['why']}  (grade {x['response'].get('grade')}, findings {[f['check'] for f in x['response'].get('findings', [])]})")
    for x in fp: print("  FALSE ALARM:", x["why"])
