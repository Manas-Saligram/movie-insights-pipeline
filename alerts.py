import csv
import ast
import hashlib
import json
from collections import defaultdict
from datetime import datetime

DATA_FILE  = "movies.csv"
LOG_FILE   = "alerts_log.txt"
STATE_FILE = "alerts_state.json"

def load_data(filepath):
    with open(filepath, 'r', encoding='utf-8') as f:
        return list(csv.DictReader(f))

def load_state():
    try:
        with open(STATE_FILE, 'r') as f:
            return json.load(f)
    except FileNotFoundError:
        return {"genres_seen": [], "row_count": 0, "checksum": ""}

def save_state(state):
    with open(STATE_FILE, 'w') as f:
        json.dump(state, f, indent=2)

def checksum(rows):
    data = json.dumps(rows, sort_keys=True).encode()
    return hashlib.sha256(data).hexdigest()

def run_alerts(rows):
    alerts = []
    ts = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    state = load_state()

    # ── Alert 1: Missing required fields ──
    required = ['id','title','budget','genres','runtime_minutes','num_votes']
    missing_field_count = 0
    for i, r in enumerate(rows, 2):
        for field in required:
            if not r.get(field) or r[field].strip() in ('', 'nan'):
                alerts.append(f"[MISSING FIELD]  Row {i}: '{field}' is empty  |  Movie: {r.get('title','unknown')}")
                missing_field_count += 1
    if missing_field_count == 0:
        alerts.append(f"[OK] No missing fields detected across {len(rows)} rows")

    # ── Alert 2: Duplicate titles ──
    titles = [r['title'].strip().lower() for r in rows]
    dupes = [t for t in set(titles) if titles.count(t) > 1]
    if dupes:
        for d in dupes:
            alerts.append(f"[DUPLICATE]  Title appears more than once: '{d}'")
    else:
        alerts.append(f"[OK] No duplicate titles found")

    # ── Alert 3: Budget anomalies (likely currency conversion errors) ──
    budget_alerts = 0
    for r in rows:
        if r['budget'] and r['budget'] not in ('nan',''):
            b = float(r['budget'])
            if b > 500_000_000:
                alerts.append(f"[BUDGET ANOMALY]  {r['title']}: budget=${b:,.0f} — likely foreign currency, not USD")
                budget_alerts += 1
    if budget_alerts == 0:
        alerts.append(f"[OK] No budget anomalies detected")

    # ── Alert 4: Vote outliers (unusually low for a top 250 movie) ──
    votes = [int(r['num_votes']) for r in rows if r['num_votes']]
    avg_votes = sum(votes) / len(votes)
    threshold = avg_votes * 0.1
    low_vote_count = 0
    for r in rows:
        v = int(r['num_votes'])
        if v < threshold:
            alerts.append(f"[LOW VOTES]  {r['title']}: only {v:,} votes (avg is {avg_votes:,.0f})")
            low_vote_count += 1
    if low_vote_count == 0:
        alerts.append(f"[OK] No unusually low vote counts detected")

    # ── Alert 5: New genres since last run ──
    all_genres = set()
    for r in rows:
        try:
            for g in ast.literal_eval(r['genres']):
                all_genres.add(g)
        except:
            pass
    prev_genres = set(state.get('genres_seen', []))
    new_genres = all_genres - prev_genres
    if new_genres and prev_genres:
        for g in new_genres:
            alerts.append(f"[NEW GENRE]  New genre detected since last run: '{g}'")
    else:
        alerts.append(f"[OK] No new genres since last run ({len(all_genres)} total genres)")

    # ── Alert 6: Row count change ──
    prev_count = state.get('row_count', 0)
    if prev_count and prev_count != len(rows):
        diff = len(rows) - prev_count
        alerts.append(f"[ROW COUNT CHANGE]  Dataset changed: {prev_count} -> {len(rows)} rows (diff: {diff:+d})")
    else:
        alerts.append(f"[OK] Row count stable at {len(rows)}")

    # ── Alert 7: Data integrity checksum ──
    current_checksum = checksum(rows)
    prev_checksum = state.get('checksum', '')
    if prev_checksum and prev_checksum != current_checksum:
        alerts.append(f"[DATA CHANGED]  Checksum mismatch — dataset has been modified since last run")
        alerts.append(f"  Previous: {prev_checksum[:16]}...")
        alerts.append(f"  Current : {current_checksum[:16]}...")
    else:
        alerts.append(f"[OK] Data integrity checksum passed")
        alerts.append(f"  SHA-256: {current_checksum[:32]}...")

    # ── Update state ──
    save_state({
        "genres_seen": list(all_genres),
        "row_count": len(rows),
        "checksum": current_checksum,
        "last_run": ts
    })

    return alerts, ts

if __name__ == "__main__":
    print(f"Loading {DATA_FILE}...")
    rows = load_data(DATA_FILE)
    alerts, ts = run_alerts(rows)

    print(f"\n{'='*60}")
    print(f"ALERTS REPORT — {ts}")
    print(f"{'='*60}")
    for a in alerts:
        print(f"  {a}")
    print(f"{'='*60}\n")

    # Append to log file
    with open(LOG_FILE, 'a', encoding='utf-8') as f:
        f.write(f"\n{'='*60}\n")
        f.write(f"RUN: {ts}\n")
        f.write(f"{'='*60}\n")
        for a in alerts:
            f.write(f"  {a}\n")

    print(f"Alerts logged to {LOG_FILE}")
    print(f"State saved to {STATE_FILE}")
