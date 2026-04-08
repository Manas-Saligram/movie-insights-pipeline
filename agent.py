import csv
import json
import hashlib
from datetime import datetime

DATA_FILE  = "movies.csv"
LOG_FILE   = "agent_log.txt"

def load_data(filepath):
    with open(filepath, 'r', encoding='utf-8') as f:
        return list(csv.DictReader(f))

def save_data(rows, filepath):
    if not rows:
        return
    with open(filepath, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)

def log_action(message):
    ts = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    entry = f"[{ts}] {message}"
    print(entry)
    with open(LOG_FILE, 'a', encoding='utf-8') as f:
        f.write(entry + "\n")

def search_movie(rows, query):
    """Search for a movie by title (partial match)"""
    query_lower = query.lower()
    matches = [r for r in rows if query_lower in r['title'].lower()]
    return matches

def get_movie_stats(rows, title):
    """Get detailed stats for a specific movie"""
    matches = search_movie(rows, title)
    if not matches:
        return None
    movie = matches[0]
    
    # Calculate percentile ranks
    all_votes = sorted([int(r['num_votes']) for r in rows if r['num_votes']])
    all_budgets = sorted([float(r['budget']) for r in rows 
                         if r['budget'] and r['budget'] not in ('nan','')])
    
    movie_votes = int(movie['num_votes'])
    vote_rank = sum(1 for v in all_votes if v <= movie_votes)
    vote_percentile = (vote_rank / len(all_votes)) * 100
    
    stats = {
        "title": movie['title'],
        "genres": movie['genres'],
        "content_rating": movie['content_rating'],
        "runtime_minutes": movie['runtime_minutes'],
        "num_votes": f"{movie_votes:,}",
        "vote_percentile": f"Top {100 - vote_percentile:.0f}%",
        "budget": f"${float(movie['budget']):,.0f}" if movie['budget'] not in ('nan','') else "Unknown",
        "description": movie['description'][:120] + "..." if len(movie['description']) > 120 else movie['description']
    }
    return stats

def recommend_similar(rows, title):
    """Find movies with similar genres"""
    import ast
    matches = search_movie(rows, title)
    if not matches:
        return []
    
    movie = matches[0]
    try:
        target_genres = set(ast.literal_eval(movie['genres']))
    except:
        return []
    
    scored = []
    for r in rows:
        if r['title'] == movie['title']:
            continue
        try:
            r_genres = set(ast.literal_eval(r['genres']))
            overlap = len(target_genres & r_genres)
            if overlap > 0:
                scored.append((r['title'], overlap, int(r['num_votes'])))
        except:
            pass
    
    # Sort by genre overlap then votes
    scored.sort(key=lambda x: (x[1], x[2]), reverse=True)
    return scored[:5]

def add_note(rows, title, note):
    """Add a custom note to a movie record"""
    for r in rows:
        if r['title'].lower() == title.lower():
            r['note'] = note
            log_action(f"Note added to '{title}': {note}")
            return True
    return False

def run_agent():
    log_action("=== Movie Research Agent Started ===")
    rows = load_data(DATA_FILE)
    log_action(f"Loaded {len(rows)} movies from {DATA_FILE}")

    print("\n" + "="*60)
    print("  MOVIE RESEARCH AGENT")
    print("  Powered by your IMDB Top 250 dataset")
    print("="*60)
    print("\nCommands:")
    print("  search <title>     — search for a movie")
    print("  stats <title>      — get detailed stats")
    print("  similar <title>    — find similar movies")
    print("  note <title> | <note> — add a note to a movie")
    print("  top <n>            — show top N by votes")
    print("  genre <name>       — filter by genre")
    print("  quit               — exit agent")
    print()

    while True:
        try:
            user_input = input("Agent > ").strip()
        except (EOFError, KeyboardInterrupt):
            break

        if not user_input:
            continue

        parts = user_input.split(' ', 1)
        command = parts[0].lower()
        arg = parts[1].strip() if len(parts) > 1 else ""

        log_action(f"Command received: {user_input}")

        if command == 'quit':
            log_action("Agent session ended by user")
            print("Goodbye!")
            break

        elif command == 'search':
            if not arg:
                print("Usage: search <title>")
                continue
            results = search_movie(rows, arg)
            if results:
                print(f"\nFound {len(results)} result(s):")
                for r in results[:5]:
                    print(f"  - {r['title']} | {r['genres']} | {int(r['num_votes']):,} votes")
            else:
                print(f"No movies found matching '{arg}'")

        elif command == 'stats':
            if not arg:
                print("Usage: stats <title>")
                continue
            stats = get_movie_stats(rows, arg)
            if stats:
                print(f"\n--- {stats['title']} ---")
                for k, v in stats.items():
                    if k != 'title':
                        print(f"  {k:<20}: {v}")
            else:
                print(f"Movie not found: '{arg}'")

        elif command == 'similar':
            if not arg:
                print("Usage: similar <title>")
                continue
            recs = recommend_similar(rows, arg)
            if recs:
                print(f"\nMovies similar to '{arg}':")
                for title, overlap, votes in recs:
                    print(f"  - {title:<40} ({overlap} shared genres, {votes:,} votes)")
            else:
                print(f"Could not find similar movies for '{arg}'")

        elif command == 'note':
            if '|' not in arg:
                print("Usage: note <title> | <your note>")
                continue
            title, note = arg.split('|', 1)
            if add_note(rows, title.strip(), note.strip()):
                save_data(rows, DATA_FILE)
                print(f"Note saved for '{title.strip()}'")
            else:
                print(f"Movie not found: '{title.strip()}'")

        elif command == 'top':
            n = int(arg) if arg.isdigit() else 10
            top = sorted(rows, key=lambda x: int(x['num_votes']), reverse=True)[:n]
            print(f"\nTop {n} movies by votes:")
            for i, r in enumerate(top, 1):
                print(f"  {i:>2}. {r['title']:<40} {int(r['num_votes']):>10,}")

        elif command == 'genre':
            if not arg:
                print("Usage: genre <name>")
                continue
            import ast
            matches = []
            for r in rows:
                try:
                    genres = [g.lower() for g in ast.literal_eval(r['genres'])]
                    if arg.lower() in genres:
                        matches.append(r)
                except:
                    pass
            print(f"\n{len(matches)} movies in genre '{arg}':")
            for r in sorted(matches, key=lambda x: int(x['num_votes']), reverse=True)[:10]:
                print(f"  - {r['title']:<40} {int(r['num_votes']):>10,} votes")

        else:
            print(f"Unknown command: '{command}'. Type 'quit' to exit.")

if __name__ == "__main__":
    run_agent()
