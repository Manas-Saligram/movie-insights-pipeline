import csv
import ast
import json
import hashlib
import statistics
from datetime import datetime
from collections import Counter, defaultdict

DATA_FILE   = "movies.csv"
REPORT_JSON = "audit_report.json"
REPORT_TXT  = "audit_report.txt"

def load_data(filepath):
    with open(filepath, 'r', encoding='utf-8') as f:
        return list(csv.DictReader(f))

def compute_checksum(rows):
    data = json.dumps(rows, sort_keys=True).encode('utf-8')
    return hashlib.sha256(data).hexdigest()

def run_audit(rows):
    ts        = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    findings  = []
    passed    = []
    warned    = []
    failed    = []

    # ── CHECK 1: Required fields ──
    required = ['id', 'title', 'budget', 'genres', 'runtime_minutes', 'num_votes', 'content_rating']
    missing_rows = []
    for i, r in enumerate(rows, 2):
        for field in required:
            if not r.get(field) or str(r[field]).strip() in ('', 'nan', 'None'):
                missing_rows.append({"row": i, "field": field, "title": r.get('title', 'unknown')})
    if missing_rows:
        failed.append({"check": "Required fields", "count": len(missing_rows), "detail": missing_rows[:10]})
    else:
        passed.append("All required fields present across 250 rows")

    # ── CHECK 2: Duplicate detection ──
    titles = [r['title'].strip().lower() for r in rows]
    dupes  = [t for t in set(titles) if titles.count(t) > 1]
    ids    = [r['id'].strip() for r in rows]
    dupe_ids = [i for i in set(ids) if ids.count(i) > 1]
    if dupes:
        failed.append({"check": "Duplicate titles", "count": len(dupes), "detail": dupes})
    else:
        passed.append("No duplicate titles detected")
    if dupe_ids:
        failed.append({"check": "Duplicate IDs", "count": len(dupe_ids), "detail": dupe_ids})
    else:
        passed.append("No duplicate IDs detected")

    # ── CHECK 3: Budget anomalies (currency conversion issues) ──
    budget_anomalies = []
    for r in rows:
        if r['budget'] and r['budget'] not in ('nan', ''):
            b = float(r['budget'])
            if b > 500_000_000:
                budget_anomalies.append({
                    "title": r['title'],
                    "budget": b,
                    "likely_issue": "Foreign currency not converted to USD"
                })
    if budget_anomalies:
        warned.append({"check": "Budget anomalies", "count": len(budget_anomalies), "detail": budget_anomalies})
    else:
        passed.append("No budget anomalies detected")

    # ── CHECK 4: Statistical outliers in votes ──
    votes = [int(r['num_votes']) for r in rows if r['num_votes']]
    mean_v  = statistics.mean(votes)
    stdev_v = statistics.stdev(votes)
    outliers = []
    for r in rows:
        v = int(r['num_votes'])
        z = (v - mean_v) / stdev_v
        if abs(z) > 2.5:
            outliers.append({"title": r['title'], "votes": v, "z_score": round(z, 2)})
    if outliers:
        warned.append({"check": "Vote outliers (z > 2.5)", "count": len(outliers), "detail": outliers})
    else:
        passed.append("No statistical vote outliers detected")

    # ── CHECK 5: Genre format validation ──
    genre_errors = []
    for r in rows:
        try:
            g = ast.literal_eval(r['genres'])
            if not isinstance(g, list):
                genre_errors.append(r['title'])
        except:
            genre_errors.append(r['title'])
    if genre_errors:
        failed.append({"check": "Genre format", "count": len(genre_errors), "detail": genre_errors})
    else:
        passed.append("All genre fields correctly formatted as lists")

    # ── CHECK 6: Runtime sanity check ──
    runtime_issues = []
    for r in rows:
        rt = int(r['runtime_minutes']) if r['runtime_minutes'] else 0
        if rt < 30 or rt > 500:
            runtime_issues.append({"title": r['title'], "runtime": rt})
    if runtime_issues:
        warned.append({"check": "Runtime outliers", "count": len(runtime_issues), "detail": runtime_issues})
    else:
        passed.append("All runtimes within expected range (30-500 min)")

    # ── CHECK 7: Content rating validation ──
    valid_ratings = {'G', 'PG', 'PG-13', 'R', 'NC-17', 'Not Rated', 'Approved', 'Passed', 'TV-14', 'Unrated'}
    unknown_ratings = []
    for r in rows:
        if r['content_rating'] and r['content_rating'] not in valid_ratings:
            unknown_ratings.append({"title": r['title'], "rating": r['content_rating']})
    if unknown_ratings:
        warned.append({"check": "Unknown content ratings", "count": len(unknown_ratings), "detail": unknown_ratings})
    else:
        passed.append("All content ratings are recognised values")

    # ── CHECK 8: Data integrity checksum ──
    checksum = compute_checksum(rows)

    # ── Build report ──
    score = len(passed) / (len(passed) + len(failed) + len(warned)) * 100

    report = {
        "metadata": {
            "generated_at": ts,
            "total_rows": len(rows),
            "data_file": DATA_FILE,
            "sha256_checksum": checksum,
            "integrity_note": "Store this checksum. If it changes on next run, the dataset was modified."
        },
        "summary": {
            "health_score": f"{score:.0f}%",
            "checks_passed": len(passed),
            "warnings": len(warned),
            "failures": len(failed),
            "total_checks": len(passed) + len(warned) + len(failed)
        },
        "passed": passed,
        "warnings": warned,
        "failures": failed
    }

    return report, checksum

def print_report(report):
    m = report['metadata']
    s = report['summary']
    lines = []
    lines.append("=" * 65)
    lines.append("  AUDIT REPORT — DATA INTEGRITY & QUALITY ANALYSIS")
    lines.append("=" * 65)
    lines.append(f"  Generated : {m['generated_at']}")
    lines.append(f"  Dataset   : {m['data_file']}  ({m['total_rows']} rows)")
    lines.append(f"  SHA-256   : {m['sha256_checksum'][:48]}...")
    lines.append("")
    lines.append(f"  HEALTH SCORE : {s['health_score']}")
    lines.append(f"  Passed: {s['checks_passed']}  |  Warnings: {s['warnings']}  |  Failures: {s['failures']}")
    lines.append("=" * 65)

    lines.append("\n[PASSED]")
    for p in report['passed']:
        lines.append(f"  ✓  {p}")

    if report['warnings']:
        lines.append("\n[WARNINGS]")
        for w in report['warnings']:
            lines.append(f"  ⚠  {w['check']} — {w['count']} issue(s)")
            for d in w['detail'][:3]:
                lines.append(f"       → {d}")

    if report['failures']:
        lines.append("\n[FAILURES]")
        for f in report['failures']:
            lines.append(f"  ✗  {f['check']} — {f['count']} issue(s)")

    lines.append("\n" + "=" * 65)
    lines.append("  END OF AUDIT REPORT")
    lines.append("=" * 65)
    return "\n".join(lines)

if __name__ == "__main__":
    print(f"Running audit on {DATA_FILE}...")
    rows    = load_data(DATA_FILE)
    report, checksum = run_audit(rows)

    # Print to screen
    txt = print_report(report)
    print(txt)

    # Save JSON report
    with open(REPORT_JSON, 'w', encoding='utf-8') as f:
        json.dump(report, f, indent=2)

    # Save text report
    with open(REPORT_TXT, 'w', encoding='utf-8') as f:
        f.write(txt)

    print(f"\nReports saved:")
    print(f"  {REPORT_JSON}  — structured JSON for programmatic use")
    print(f"  {REPORT_TXT}   — human-readable audit report")
    print(f"\nChecksum: {checksum}")
    print("Store this checksum — if it changes on next run, your data was modified.")
