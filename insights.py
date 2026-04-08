import csv
import ast
from collections import Counter, defaultdict
from datetime import datetime

DATA_FILE = "movies.csv"
REPORT_FILE = "insights_report.txt"

def load_data(filepath):
    with open(filepath, 'r', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        return list(reader)

def parse_genres(genre_str):
    try:
        return ast.literal_eval(genre_str)
    except:
        return []

def run_insights(rows):
    report = []
    report.append("=" * 60)
    report.append("MOVIE INSIGHTS REPORT")
    report.append(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    report.append(f"Total movies analysed: {len(rows)}")
    report.append("=" * 60)

    # ── Section 1: Basic Stats ──
    report.append("\n[1] BASIC STATISTICS")
    budgets = [float(r['budget']) for r in rows if r['budget'] and r['budget'] not in ('nan','')]
    votes   = [int(r['num_votes']) for r in rows if r['num_votes']]
    runtimes = [int(r['runtime_minutes']) for r in rows if r['runtime_minutes']]

    report.append(f"  Average budget    : ${sum(budgets)/len(budgets):>15,.0f}")
    report.append(f"  Highest budget    : ${max(budgets):>15,.0f}")
    report.append(f"  Lowest budget     : ${min(budgets):>15,.0f}")
    report.append(f"  Average votes     : {sum(votes)/len(votes):>15,.0f}")
    report.append(f"  Most voted        : {max(votes):>15,.0f}")
    report.append(f"  Average runtime   : {sum(runtimes)/len(runtimes):>15.0f} min")

    # ── Section 2: Top 10 by votes ──
    report.append("\n[2] TOP 10 MOST VOTED MOVIES")
    top10 = sorted(rows, key=lambda x: int(x['num_votes']), reverse=True)[:10]
    for i, r in enumerate(top10, 1):
        report.append(f"  {i:>2}. {r['title']:<40} {int(r['num_votes']):>12,} votes")

    # ── Section 3: Genre breakdown ──
    report.append("\n[3] GENRE BREAKDOWN (by avg votes)")
    genre_votes = defaultdict(list)
    for r in rows:
        for g in parse_genres(r['genres']):
            genre_votes[g].append(int(r['num_votes']))
    genre_avg = {g: sum(v)/len(v) for g, v in genre_votes.items() if len(v) >= 3}
    for g, avg in sorted(genre_avg.items(), key=lambda x: x[1], reverse=True):
        bar = '█' * int(avg / 100000)
        report.append(f"  {g:<15} {avg:>10,.0f} votes  {bar}")

    # ── Section 4: Content rating ──
    report.append("\n[4] CONTENT RATING DISTRIBUTION")
    ratings = Counter(r['content_rating'] for r in rows if r['content_rating'])
    for rating, count in ratings.most_common():
        pct = count / len(rows) * 100
        bar = '█' * int(pct / 2)
        report.append(f"  {rating:<12} {count:>4} movies  ({pct:>5.1f}%)  {bar}")

    # ── Section 5: Runtime sweet spot ──
    report.append("\n[5] RUNTIME SWEET SPOT")
    buckets = defaultdict(list)
    for r in rows:
        rt = int(r['runtime_minutes'])
        v  = int(r['num_votes'])
        if   rt < 90:  buckets['Under 90 min'].append(v)
        elif rt < 120: buckets['90-120 min'].append(v)
        elif rt < 150: buckets['120-150 min'].append(v)
        elif rt < 180: buckets['150-180 min'].append(v)
        else:          buckets['Over 180 min'].append(v)
    for label in ['Under 90 min','90-120 min','120-150 min','150-180 min','Over 180 min']:
        v = buckets[label]
        avg = sum(v)/len(v) if v else 0
        report.append(f"  {label:<15} {len(v):>3} movies  avg {avg:>10,.0f} votes")

    # ── Section 6: Budget efficiency ──
    report.append("\n[6] BUDGET EFFICIENCY (votes per $1M budget)")
    eff_data = []
    for r in rows:
        if r['budget'] and r['budget'] not in ('nan','') and float(r['budget']) > 0:
            b = float(r['budget'])
            v = int(r['num_votes'])
            if b < 500_000_000:  # exclude likely currency conversion errors
                eff_data.append((r['title'], b, v, v / (b / 1_000_000)))
    top_eff = sorted(eff_data, key=lambda x: x[3], reverse=True)[:5]
    report.append("  Top 5 most vote-efficient movies:")
    for title, b, v, e in top_eff:
        report.append(f"  {title:<40} {e:>8,.0f} votes per $1M")

    report.append("\n" + "=" * 60)
    report.append("END OF REPORT")
    report.append("=" * 60)
    return "\n".join(report)

if __name__ == "__main__":
    print(f"Loading data from {DATA_FILE}...")
    rows = load_data(DATA_FILE)
    print(f"Loaded {len(rows)} movies. Running analysis...")
    report = run_insights(rows)
    print(report)
    with open(REPORT_FILE, 'w', encoding='utf-8') as f:
        f.write(report)
    print(f"\nReport saved to {REPORT_FILE}")
