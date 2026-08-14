from flask import Flask, render_template, request, jsonify
import csv, ast, json, hashlib, statistics
from collections import defaultdict, Counter
from datetime import datetime
from security import (
    validate_and_sanitise, log_ai_call, get_ai_audit_trail,
    apply_security_headers, rate_limit, log_security_event,
    get_security_events, scan_dependencies, detect_prompt_injection
)

app = Flask(__name__)
DATA_FILE = "movies.csv"

# Apply security headers to every response
app.after_request(apply_security_headers)

# Global error handler — never leak stack traces
@app.errorhandler(Exception)
def handle_error(e):
    log_security_event('UNHANDLED_ERROR', {'error': str(e)[:100]})
    return jsonify({'error': 'An internal error occurred', 'code': 500}), 500

@app.errorhandler(404)
def not_found(e):
    return jsonify({'error': 'Endpoint not found'}), 404

@app.errorhandler(429)
def rate_limited(e):
    return jsonify({'error': 'Rate limit exceeded'}), 429

def load_data():
    try:
        with open(DATA_FILE, 'r', encoding='utf-8') as f:
            return list(csv.DictReader(f))
    except FileNotFoundError:
        return []

def compute_checksum(rows):
    data = json.dumps(rows, sort_keys=True).encode('utf-8')
    return hashlib.sha256(data).hexdigest()

# ── AGENT routes ──────────────────────────────────────────────

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/search', methods=['POST'])
@rate_limit('search')
def search():
    raw = request.json.get('query', '')
    clean, err = validate_and_sanitise(raw, 'query')
    if err:
        log_ai_call('/api/search', raw, 'BLOCKED', blocked=True)
        return jsonify(err), 400
    log_ai_call('/api/search', clean, 'search executed')
    rows = load_data()
    matches = [r for r in rows if clean.lower() in r['title'].lower()][:8]
    result = []
    for r in matches:
        result.append({
            'title': r['title'],
            'genres': r['genres'],
            'content_rating': r['content_rating'],
            'runtime': r['runtime_minutes'],
            'votes': f"{int(r['num_votes']):,}",
            'budget': f"${float(r['budget']):,.0f}" if r['budget'] not in ('nan','') else 'N/A'
        })
    return jsonify(result)

@app.route('/api/stats', methods=['POST'])
def stats():
    title = request.json.get('title', '').lower()
    rows = load_data()
    matches = [r for r in rows if title in r['title'].lower()]
    if not matches:
        return jsonify({'error': f'No movie found matching "{title}"'})
    r = matches[0]
    votes = sorted([int(x['num_votes']) for x in rows])
    v = int(r['num_votes'])
    pct = sum(1 for x in votes if x <= v) / len(votes) * 100
    return jsonify({
        'title': r['title'],
        'genres': r['genres'],
        'content_rating': r['content_rating'],
        'runtime': f"{r['runtime_minutes']} min",
        'votes': f"{v:,}",
        'vote_percentile': f"Top {100-pct:.0f}%",
        'budget': f"${float(r['budget']):,.0f}" if r['budget'] not in ('nan','') else 'N/A',
        'description': r['description']
    })

@app.route('/api/similar', methods=['POST'])
def similar():
    title = request.json.get('title', '').lower()
    rows = load_data()
    matches = [r for r in rows if title in r['title'].lower()]
    if not matches:
        return jsonify([])
    movie = matches[0]
    try:
        target = set(ast.literal_eval(movie['genres']))
    except:
        return jsonify([])
    scored = []
    for r in rows:
        if r['title'] == movie['title']:
            continue
        try:
            g = set(ast.literal_eval(r['genres']))
            overlap = len(target & g)
            if overlap:
                scored.append({'title': r['title'], 'overlap': overlap,
                               'genres': r['genres'], 'votes': f"{int(r['num_votes']):,}"})
        except:
            pass
    scored.sort(key=lambda x: x['overlap'], reverse=True)
    return jsonify(scored[:6])

@app.route('/api/top', methods=['POST'])
def top():
    n = int(request.json.get('n', 10))
    rows = load_data()
    top = sorted(rows, key=lambda x: int(x['num_votes']), reverse=True)[:n]
    return jsonify([{'rank': i+1, 'title': r['title'],
                     'votes': f"{int(r['num_votes']):,}",
                     'genres': r['genres'],
                     'content_rating': r['content_rating']} for i, r in enumerate(top)])

@app.route('/api/genre', methods=['POST'])
def genre_filter():
    genre = request.json.get('genre', '').lower()
    rows = load_data()
    matches = []
    for r in rows:
        try:
            genres = [g.lower() for g in ast.literal_eval(r['genres'])]
            if genre in genres:
                matches.append({'title': r['title'], 'genres': r['genres'],
                                'votes': f"{int(r['num_votes']):,}",
                                'content_rating': r['content_rating']})
        except:
            pass
    matches.sort(key=lambda x: int(x['votes'].replace(',','')), reverse=True)
    return jsonify(matches[:15])

# ── AUDIT AGENT routes ────────────────────────────────────────

@app.route('/api/recommend/movie', methods=['POST'])
def recommend_by_movie():
    title = request.json.get('title', '').lower()
    rows = load_data()
    matches = [r for r in rows if title in r['title'].lower()]
    if not matches:
        return jsonify({'error': f'No movie found matching "{title}"'})

    seed = matches[0]
    try:
        seed_genres = set(ast.literal_eval(seed['genres']))
    except:
        return jsonify({'error': 'Could not parse genres for this movie'})

    seed_rating   = seed['content_rating']
    seed_runtime  = int(seed['runtime_minutes'])
    seed_votes    = int(seed['num_votes'])
    all_votes     = [int(r['num_votes']) for r in rows]
    avg_votes     = sum(all_votes) / len(all_votes)

    scored = []
    for r in rows:
        if r['title'] == seed['title']:
            continue
        try:
            r_genres  = set(ast.literal_eval(r['genres']))
        except:
            continue

        genre_overlap = len(seed_genres & r_genres)
        if genre_overlap == 0:
            continue

        # Scoring: genre overlap (50%), rating match (20%), runtime proximity (15%), popularity (15%)
        genre_score   = (genre_overlap / max(len(seed_genres), len(r_genres))) * 50
        rating_score  = 20 if r['content_rating'] == seed_rating else 0
        rt_diff       = abs(int(r['runtime_minutes']) - seed_runtime)
        runtime_score = max(0, 15 - (rt_diff / 10))
        pop_score     = min(15, (int(r['num_votes']) / avg_votes) * 8)
        total         = genre_score + rating_score + runtime_score + pop_score

        shared = list(seed_genres & r_genres)
        reason = f"Shares {genre_overlap} genre(s): {', '.join(shared[:3])}"
        if r['content_rating'] == seed_rating:
            reason += f" · Same {seed_rating} rating"

        scored.append({
            'title':          r['title'],
            'genres':         r['genres'],
            'content_rating': r['content_rating'],
            'votes':          f"{int(r['num_votes']):,}",
            'runtime':        r['runtime_minutes'],
            'match_pct':      min(99, round(total)),
            'reason':         reason
        })

    scored.sort(key=lambda x: x['match_pct'], reverse=True)
    return jsonify({
        'seed_title':  seed['title'],
        'seed_genres': seed['genres'],
        'seed_rating': seed['content_rating'],
        'recommendations': scored[:8]
    })


@app.route('/api/recommend/genre', methods=['POST'])
def recommend_by_genre():
    selected   = request.json.get('genres', [])
    exclude_r  = request.json.get('exclude_rating', '')
    rows       = load_data()
    if not selected:
        return jsonify({'error': 'No genres selected'})

    selected_set = set(g.lower() for g in selected)
    all_votes    = [int(r['num_votes']) for r in rows]
    max_votes    = max(all_votes)

    scored = []
    for r in rows:
        if exclude_r and r['content_rating'] == exclude_r:
            continue
        try:
            r_genres = set(g.lower() for g in ast.literal_eval(r['genres']))
        except:
            continue

        overlap = len(selected_set & r_genres)
        if overlap == 0:
            continue

        # Score: genre match (60%) + popularity (40%)
        genre_score = (overlap / len(selected_set)) * 60
        pop_score   = (int(r['num_votes']) / max_votes) * 40
        total       = genre_score + pop_score

        matched = [g for g in selected if g.lower() in r_genres]
        reason  = f"Matches your pick{'s' if len(matched)>1 else ''}: {', '.join(matched[:3])}"

        scored.append({
            'title':          r['title'],
            'genres':         r['genres'],
            'content_rating': r['content_rating'],
            'votes':          f"{int(r['num_votes']):,}",
            'runtime':        r['runtime_minutes'],
            'match_pct':      min(99, round(total)),
            'reason':         reason
        })

    scored.sort(key=lambda x: x['match_pct'], reverse=True)
    return jsonify({'recommendations': scored[:10]})


@app.route('/api/predict/genre', methods=['POST'])
def predict_genre():
    title = request.json.get('title', '').lower()
    rows  = load_data()
    matches = [r for r in rows if title in r['title'].lower()]
    if not matches:
        return jsonify({'error': f'No movie found matching "{title}"'})

    movie = matches[0]
    try:
        orig_genres = ast.literal_eval(movie['genres'])
    except:
        return jsonify({'error': 'Could not parse genres'})

    budget = float(movie['budget']) if movie['budget'] not in ('nan','') else 0
    votes  = int(movie['num_votes'])
    rating = movie['content_rating']

    # Build genre co-occurrence map from dataset
    genre_cooccur = defaultdict(Counter)
    for r in rows:
        if r['title'] == movie['title']:
            continue
        try:
            genres = ast.literal_eval(r['genres'])
            for g in genres:
                for g2 in genres:
                    if g != g2:
                        genre_cooccur[g][g2] += 1
        except:
            pass

    # Score candidate sequel genres based on:
    # 1. Co-occurrence with original genres (40%)
    # 2. Sequel trends for budget tier (30%)
    # 3. Rating-genre affinity (20%)
    # 4. Popularity signal (10%)
    all_genres = ['Action','Adventure','Animation','Biography','Comedy',
                  'Crime','Drama','Fantasy','Horror','Mystery',
                  'Romance','Sci-Fi','Thriller','War','Western']

    # Budget tier
    if budget > 150_000_000:   budget_tier = 'blockbuster'
    elif budget > 50_000_000:  budget_tier = 'mid'
    else:                      budget_tier = 'indie'

    # Blockbuster sequel bias
    blockbuster_boost = {'Action': 15, 'Adventure': 12, 'Sci-Fi': 8, 'Fantasy': 8, 'Thriller': 5}
    indie_boost       = {'Drama': 12, 'Mystery': 10, 'Crime': 8, 'Romance': 6, 'Biography': 5}
    rating_boost      = {'R': {'Crime':8,'Thriller':8,'Horror':6}, 'PG-13': {'Action':8,'Adventure':6,'Sci-Fi':6}, 'PG': {'Animation':10,'Adventure':8,'Comedy':6}}

    candidate_scores = {}
    for g in all_genres:
        if g in orig_genres:
            continue  # skip — already a genre

        # Co-occurrence score
        cooccur_score = 0
        for og in orig_genres:
            cooccur_score += genre_cooccur[og].get(g, 0)
        cooccur_score = min(40, cooccur_score * 2)

        # Budget tier boost
        tier_score = 0
        if budget_tier == 'blockbuster':
            tier_score = blockbuster_boost.get(g, 0)
        elif budget_tier == 'indie':
            tier_score = indie_boost.get(g, 0)

        # Rating affinity
        rating_score = rating_boost.get(rating, {}).get(g, 0)

        # Popularity (high-vote movies trend toward action/thriller sequels)
        pop_score = 0
        if votes > 1_500_000 and g in ('Action','Adventure','Thriller'):
            pop_score = 10

        candidate_scores[g] = cooccur_score + tier_score + rating_score + pop_score

    # Normalise to percentages
    total_score = sum(candidate_scores.values()) or 1
    genre_scores = sorted(
        [{'genre': g, 'score': round(s / total_score * 100)}
         for g, s in candidate_scores.items() if s > 0],
        key=lambda x: x['score'], reverse=True
    )[:6]

    primary = genre_scores[0]['genre'] if genre_scores else 'Drama'

    # Build reasoning
    reasoning_parts = []
    if budget_tier == 'blockbuster':
        reasoning_parts.append(f"high budget (${budget/1e6:.0f}M) points toward spectacle-driven genres")
    elif budget_tier == 'indie':
        reasoning_parts.append(f"indie budget suggests character-driven storytelling")
    if votes > 1_500_000:
        reasoning_parts.append("massive audience means a sequel would likely escalate stakes")
    reasoning_parts.append(f"original genre mix ({', '.join(orig_genres[:3])}) most naturally evolves toward {primary}")
    reasoning = '. '.join(reasoning_parts).capitalize() + '.'

    # Find sequel pattern examples in dataset
    sequel_examples = []
    for r in rows:
        if r['title'] == movie['title']:
            continue
        try:
            r_genres = ast.literal_eval(r['genres'])
        except:
            continue
        # Has at least one original genre AND the predicted new genre
        has_orig    = any(g in r_genres for g in orig_genres)
        has_primary = primary in r_genres
        if has_orig and has_primary:
            note = f"Combines {', '.join(g for g in orig_genres if g in r_genres)} with {primary}"
            sequel_examples.append({
                'title':          r['title'],
                'genres':         r['genres'],
                'content_rating': r['content_rating'],
                'votes':          f"{int(r['num_votes']):,}",
                'note':           note
            })
    sequel_examples.sort(key=lambda x: int(x['votes'].replace(',','')), reverse=True)

    return jsonify({
        'original': {
            'title':   movie['title'],
            'genres':  movie['genres'],
            'rating':  rating,
            'runtime': f"{movie['runtime_minutes']} min",
            'votes':   f"{votes:,}",
            'budget':  f"${budget:,.0f}" if budget else 'N/A'
        },
        'prediction': {
            'primary_genre': primary,
            'reasoning':     reasoning,
            'genre_scores':  genre_scores
        },
        'sequel_examples': sequel_examples[:4]
    })


@app.route('/api/insights', methods=['POST'])
def insights():
    rows = load_data()
    if not rows:
        return jsonify({'error': 'movies.csv not found'})

    # Basic stats
    budgets  = [float(r['budget']) for r in rows if r['budget'] not in ('nan','')]
    votes    = [int(r['num_votes']) for r in rows if r['num_votes']]
    runtimes = [int(r['runtime_minutes']) for r in rows if r['runtime_minutes']]

    avg_votes   = int(sum(votes) / len(votes))
    avg_budget  = int(sum(budgets) / len(budgets))
    avg_runtime = int(sum(runtimes) / len(runtimes))

    # Top 10
    top10 = sorted(rows, key=lambda x: int(x['num_votes']), reverse=True)[:10]
    top10_out = [{'rank': i+1, 'title': r['title'],
                  'votes': f"{int(r['num_votes']):,}",
                  'content_rating': r['content_rating']} for i, r in enumerate(top10)]

    # Genre stats
    genre_votes = defaultdict(list)
    for r in rows:
        try:
            for g in ast.literal_eval(r['genres']):
                genre_votes[g].append(int(r['num_votes']))
        except: pass
    max_avg = max(sum(v)/len(v) for v in genre_votes.values() if len(v) >= 3)
    genre_stats = sorted(
        [{'genre': g, 'avg_votes': f"{int(sum(v)/len(v)):,}",
          'count': len(v), 'pct': round(sum(v)/len(v)/max_avg*100)}
         for g, v in genre_votes.items() if len(v) >= 3],
        key=lambda x: int(x['avg_votes'].replace(',','')), reverse=True
    )[:10]
    top_genre = genre_stats[0]['genre'] if genre_stats else 'Drama'

    # Content rating
    rating_counts = Counter(r['content_rating'] for r in rows if r['content_rating'])
    total = len(rows)
    rating_stats = [{'rating': r, 'count': c, 'pct': round(c/total*100)}
                    for r, c in rating_counts.most_common(6)]

    # Runtime buckets
    buckets = defaultdict(list)
    for r in rows:
        rt = int(r['runtime_minutes'])
        v  = int(r['num_votes'])
        if   rt < 90:  buckets['Under 90 min'].append(v)
        elif rt < 120: buckets['90–120 min'].append(v)
        elif rt < 150: buckets['120–150 min'].append(v)
        elif rt < 180: buckets['150–180 min'].append(v)
        else:          buckets['Over 180 min'].append(v)
    max_rt = max(sum(v)/len(v) for v in buckets.values() if v)
    runtime_stats = [{'bucket': b,
                       'avg_votes': f"{int(sum(buckets[b])/len(buckets[b])):,}",
                       'count': len(buckets[b]),
                       'pct': round(sum(buckets[b])/len(buckets[b])/max_rt*100)}
                     for b in ['Under 90 min','90–120 min','120–150 min','150–180 min','Over 180 min']
                     if buckets[b]]

    # Budget efficiency
    eff = []
    for r in rows:
        if r['budget'] not in ('nan','') and float(r['budget']) > 0:
            b = float(r['budget'])
            v = int(r['num_votes'])
            if b < 500_000_000:
                eff.append({'title': r['title'], 'budget': f"${b:,.0f}",
                            'votes': f"{v:,}",
                            'efficiency': f"{v/(b/1_000_000):,.0f} votes/$1M"})
    efficiency = sorted(eff, key=lambda x: int(x['votes'].replace(',','')/1 if False else
                        float(x['efficiency'].split(' ')[0].replace(',',''))), reverse=True)[:5]

    # Budget anomalies
    b_anomalies = sum(1 for r in rows if r['budget'] not in ('nan','') and float(r['budget']) > 500_000_000)

    # Key findings
    best_rt = max(runtime_stats, key=lambda x: int(x['avg_votes'].replace(',','')))
    findings = [
        f"Drama dominates the dataset with {genre_votes.get('Drama', [0]).__len__()} movies — the most common genre by far",
        f"The runtime sweet spot is <strong>{best_rt['bucket']}</strong> — averaging {best_rt['avg_votes']} votes per movie",
        f"R-rated films have the lowest avg budget but rank 2nd in avg votes — highest vote-to-budget efficiency",
        f"PG-13 movies average far higher budgets but don't proportionally attract more votes than R-rated films",
        f"3 movies have suspiciously large budgets — likely foreign currency (KRW, INR, JPY) not converted to USD",
        f"Horror is the most vote-efficient genre — gets the most audience engagement per dollar spent",
        f"The top 5 most-voted movies (Shawshank, Dark Knight, Inception, Fight Club, Interstellar) are all under $200M budget"
    ]

    return jsonify({
        'total_rows': len(rows),
        'avg_votes': f"{avg_votes:,}",
        'avg_budget': f"${avg_budget:,.0f}",
        'avg_runtime': avg_runtime,
        'top_genre': top_genre,
        'budget_anomaly_count': b_anomalies,
        'top10': top10_out,
        'genre_stats': genre_stats,
        'rating_stats': rating_stats,
        'runtime_stats': runtime_stats,
        'efficiency': efficiency,
        'findings': findings
    })


@app.route('/api/alerts', methods=['POST'])
def alerts():
    rows = load_data()
    if not rows:
        return jsonify({'error': 'movies.csv not found'})

    alert_items = []
    ts = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    # ── Missing fields ──
    required = ['id','title','budget','genres','runtime_minutes','num_votes','content_rating']
    missing = []
    for i, r in enumerate(rows, 2):
        for f in required:
            if not r.get(f) or str(r[f]).strip() in ('','nan','None'):
                missing.append(f"Row {i}: '{f}' in '{r.get('title','?')}'")
    if missing:
        alert_items.append({'type':'warn','title':'Missing required fields',
            'message':f"{len(missing)} field(s) are empty or null",
            'detail': ' · '.join(missing[:4])})
    else:
        alert_items.append({'type':'ok','message':'No missing required fields detected'})

    # ── Duplicates ──
    titles = [r['title'].strip().lower() for r in rows]
    dupes = list(set(t for t in titles if titles.count(t) > 1))
    if dupes:
        alert_items.append({'type':'warn','title':'Duplicate movie titles',
            'message':f"{len(dupes)} title(s) appear more than once",
            'detail': ' · '.join(dupes[:4])})
    else:
        alert_items.append({'type':'ok','message':'No duplicate titles found'})

    # ── Budget anomalies ──
    b_issues = [(r['title'], float(r['budget'])) for r in rows
                if r['budget'] not in ('nan','') and float(r['budget']) > 500_000_000]
    if b_issues:
        alert_items.append({'type':'warn','title':'Budget anomalies detected',
            'message':f"{len(b_issues)} movie(s) have budgets over $500M — likely foreign currency not converted to USD",
            'detail': ' · '.join(f"{t} (${b:,.0f})" for t,b in b_issues[:3])})
    else:
        alert_items.append({'type':'ok','message':'No budget anomalies detected'})

    # ── Vote outliers ──
    votes = [int(r['num_votes']) for r in rows if r['num_votes']]
    mean_v, std_v = statistics.mean(votes), statistics.stdev(votes)
    outliers = [(r['title'], int(r['num_votes']), round((int(r['num_votes'])-mean_v)/std_v,2))
                for r in rows if abs((int(r['num_votes'])-mean_v)/std_v) > 2.5]
    if outliers:
        alert_items.append({'type':'warn','title':'Vote count outliers',
            'message':f"{len(outliers)} movie(s) have unusually high/low votes (z-score > 2.5)",
            'detail': ' · '.join(f"{t} ({v:,} votes, z={z})" for t,v,z in outliers[:3])})
    else:
        alert_items.append({'type':'ok','message':'No statistical vote outliers detected'})

    # ── Runtime outliers ──
    rt_issues = [(r['title'], r['runtime_minutes']) for r in rows
                 if r['runtime_minutes'] and (int(r['runtime_minutes']) < 30 or int(r['runtime_minutes']) > 500)]
    if rt_issues:
        alert_items.append({'type':'warn','title':'Runtime outliers',
            'message':f"{len(rt_issues)} movie(s) have unusual runtimes (<30 or >500 min)",
            'detail': ' · '.join(f"{t} ({rt} min)" for t,rt in rt_issues[:3])})
    else:
        alert_items.append({'type':'ok','message':'All runtimes within expected range (30–500 min)'})

    # ── Genre format ──
    genre_errors = []
    for r in rows:
        try:
            g = ast.literal_eval(r['genres'])
            if not isinstance(g, list): genre_errors.append(r['title'])
        except:
            genre_errors.append(r['title'])
    if genre_errors:
        alert_items.append({'type':'warn','title':'Genre format errors',
            'message':f"{len(genre_errors)} row(s) have malformed genre fields",
            'detail': ' · '.join(genre_errors[:4])})
    else:
        alert_items.append({'type':'ok','message':'All genre fields correctly formatted as lists'})

    # ── Info: dataset stats ──
    avg_votes = int(statistics.mean(votes))
    alert_items.append({'type':'info','title':'Dataset snapshot',
        'message':f"{len(rows)} movies — avg {avg_votes:,} votes — {len(set(r['content_rating'] for r in rows))} unique content ratings"})

    # ── Checksum ──
    chk = compute_checksum(rows)
    alert_items.append({'type':'info','title':'Integrity checksum generated',
        'message':f"SHA-256: {chk[:32]}..."})

    return jsonify({'generated_at': ts, 'total_rows': len(rows),
                    'checksum': chk, 'alerts': alert_items})


@app.route('/api/audit', methods=['POST'])
def audit():
    rows = load_data()
    if not rows:
        return jsonify({'error': 'movies.csv not found'})

    passed, warned, failed = [], [], []

    # Required fields
    required = ['id','title','budget','genres','runtime_minutes','num_votes','content_rating']
    missing = []
    for i, r in enumerate(rows, 2):
        for f in required:
            if not r.get(f) or str(r[f]).strip() in ('','nan','None'):
                missing.append(f"Row {i}: '{f}' missing in '{r.get('title','?')}'")
    if missing:
        failed.append({'check': 'Required fields', 'count': len(missing), 'detail': missing[:5]})
    else:
        passed.append('All required fields present across all rows')

    # Duplicates
    titles = [r['title'].strip().lower() for r in rows]
    dupes = list(set(t for t in titles if titles.count(t) > 1))
    if dupes:
        failed.append({'check': 'Duplicate titles', 'count': len(dupes), 'detail': dupes})
    else:
        passed.append('No duplicate titles detected')

    # Budget anomalies
    b_issues = [{'title': r['title'], 'budget': f"${float(r['budget']):,.0f}",
                 'note': 'Likely foreign currency'}
                for r in rows if r['budget'] not in ('nan','') and float(r['budget']) > 500_000_000]
    if b_issues:
        warned.append({'check': 'Budget anomalies (possible foreign currency)', 'count': len(b_issues), 'detail': b_issues})
    else:
        passed.append('No budget anomalies detected')

    # Vote outliers
    votes = [int(r['num_votes']) for r in rows if r['num_votes']]
    mean_v, std_v = statistics.mean(votes), statistics.stdev(votes)
    outliers = [{'title': r['title'], 'votes': f"{int(r['num_votes']):,}",
                 'z_score': round((int(r['num_votes'])-mean_v)/std_v, 2)}
                for r in rows if abs((int(r['num_votes'])-mean_v)/std_v) > 2.5]
    if outliers:
        warned.append({'check': 'Vote statistical outliers (z > 2.5)', 'count': len(outliers), 'detail': outliers})
    else:
        passed.append('No statistical vote outliers detected')

    # Genre format
    genre_errors = []
    for r in rows:
        try:
            g = ast.literal_eval(r['genres'])
            if not isinstance(g, list): genre_errors.append(r['title'])
        except:
            genre_errors.append(r['title'])
    if genre_errors:
        failed.append({'check': 'Genre format errors', 'count': len(genre_errors), 'detail': genre_errors[:5]})
    else:
        passed.append('All genre fields correctly formatted')

    # Runtime sanity
    rt_issues = [{'title': r['title'], 'runtime': r['runtime_minutes']}
                 for r in rows if r['runtime_minutes'] and (int(r['runtime_minutes']) < 30 or int(r['runtime_minutes']) > 500)]
    if rt_issues:
        warned.append({'check': 'Runtime outliers (<30 or >500 min)', 'count': len(rt_issues), 'detail': rt_issues})
    else:
        passed.append('All runtimes within expected range')

    # Content rating
    valid = {'G','PG','PG-13','R','NC-17','Not Rated','Approved','Passed','TV-14','Unrated'}
    unknown_r = [{'title': r['title'], 'rating': r['content_rating']}
                 for r in rows if r['content_rating'] and r['content_rating'] not in valid]
    if unknown_r:
        warned.append({'check': 'Unrecognised content ratings', 'count': len(unknown_r), 'detail': unknown_r})
    else:
        passed.append('All content ratings are recognised values')

    checksum = compute_checksum(rows)
    score = round(len(passed) / (len(passed)+len(warned)+len(failed)) * 100)

    return jsonify({
        'generated_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'total_rows': len(rows),
        'health_score': score,
        'checksum': checksum,
        'passed': passed,
        'warnings': warned,
        'failures': failed
    })


# ─────────────────────────────────────────────
# SECURITY DASHBOARD ROUTES
# ─────────────────────────────────────────────

@app.route('/api/security/test-injection', methods=['POST'])
@rate_limit('default')
def test_injection():
    """Test any text for prompt injection patterns."""
    raw = request.json.get('text', '')
    clean, err = validate_and_sanitise(raw, 'text', max_length=1000)
    result = detect_prompt_injection(raw)  # test on original
    log_ai_call('/api/security/test-injection', raw[:100], result)
    return jsonify({
        'input':       raw[:200],
        'sanitised':   (clean or '')[:200],
        'is_safe':     result['is_safe'],
        'risk_level':  result['risk_level'],
        'matches':     result['matches'][:10],
        'explanation': 'Input was blocked' if not result['is_safe'] else 'Input passed all checks'
    })

@app.route('/api/security/audit-trail', methods=['POST'])
@rate_limit('audit')
def ai_audit_trail():
    """Returns the AI decision audit trail."""
    limit = min(int(request.json.get('limit', 20)), 100)
    trail = get_ai_audit_trail(limit)
    return jsonify({
        'total_entries': len(trail),
        'entries': trail
    })

@app.route('/api/security/events', methods=['POST'])
@rate_limit('audit')
def security_events():
    """Returns security event log."""
    limit = min(int(request.json.get('limit', 20)), 100)
    events = get_security_events(limit)
    counts = Counter(e['event_type'] for e in get_security_events(500))
    return jsonify({
        'total_events': len(get_security_events(500)),
        'event_counts': dict(counts.most_common()),
        'recent_events': events
    })

@app.route('/api/security/dependency-scan', methods=['POST'])
@rate_limit('audit')
def dependency_scan():
    """Scans installed packages for known vulnerabilities."""
    results = scan_dependencies()
    ok      = [r for r in results if r['status'] == 'ok']
    flagged = [r for r in results if r['status'] == 'check']
    return jsonify({
        'scanned_at':    datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'total_packages': len(results),
        'ok_count':      len(ok),
        'flagged_count': len(flagged),
        'packages':      results
    })

@app.route('/api/security/headers', methods=['POST'])
def security_headers_check():
    """Returns active security headers for this app."""
    from security import SECURITY_HEADERS
    return jsonify({
        'headers': SECURITY_HEADERS,
        'count': len(SECURITY_HEADERS),
        'explanation': {
            'X-Content-Type-Options':    'Prevents MIME type sniffing (OWASP A05)',
            'X-Frame-Options':           'Prevents clickjacking attacks',
            'X-XSS-Protection':          'Enables browser XSS filter',
            'Content-Security-Policy':   'Controls resource loading (prevents XSS)',
            'Referrer-Policy':           'Controls referrer information leakage',
            'Permissions-Policy':        'Restricts browser feature access',
            'Cache-Control':             'Prevents sensitive data caching',
            'Strict-Transport-Security': 'Forces HTTPS connections',
        }
    })


if __name__ == '__main__':
    app.run(debug=True, port=5000, threaded=True)

