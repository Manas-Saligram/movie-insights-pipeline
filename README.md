# Movie Insights AI Pipeline
### Claude Desktop + Apollo MCP + Python | Interview Portfolio Project

---

## What This Project Is

An end-to-end AI-powered data pipeline built on the IMDB Top 250 dataset.
Built to demonstrate real engineering skills for security engineer interviews.

---

## Tech Stack

| Tool | Role |
|------|------|
| Claude Desktop | AI interface + MCP orchestration |
| Apollo.io MCP | B2B data enrichment connector |
| Google Drive MCP | Cloud data access |
| Python 3 | Scripts and agents |
| Chart.js | Dashboard visualisation |

---

## Project Structure

```
movie-insights-project/
├── movies.csv          # IMDB Top 250 dataset (your data)
├── insights.py         # Full analysis report generator
├── alerts.py           # Anomaly detection + data monitoring
├── agent.py            # Interactive movie research agent
├── audit_agent.py      # Data integrity + security audit agent
├── dashboard.html      # Visual browser dashboard
├── alerts_log.txt      # Running log of all alert runs
├── audit_report.json   # Structured audit report (JSON)
├── audit_report.txt    # Human-readable audit report
├── alerts_state.json   # State file for change detection
└── README.md           # This file
```

---

## How to Run

```bash
# Install Python from https://python.org (if not already installed)
# Place movies.csv in the same folder as the scripts

python insights.py      # Generate full analysis report
python alerts.py        # Run anomaly detection + data quality checks
python agent.py         # Launch interactive research agent
python audit_agent.py   # Run security-style data audit
```

Open `dashboard.html` in any browser — no server needed.

---

## Agent Commands (agent.py)

```
search <title>              Search for a movie by title
stats <title>               Get detailed stats + percentile ranking
similar <title>             Find movies with similar genres
top <n>                     Show top N movies by votes
genre <name>                Filter movies by genre
note <title> | <note>       Add a personal note to a movie
quit                        Exit the agent
```

---

## Security Concepts Demonstrated

| What I Built | Security Concept |
|---|---|
| API key in config file | Secrets management |
| OAuth for Google Drive | Delegated auth, least privilege |
| alerts.py thresholds | Anomaly detection (SIEM-style) |
| audit_agent.py checksums | Data integrity, tamper detection |
| alerts_log.txt | Audit logging, traceability |
| .gitignore for credentials | Secure SDLC, secrets hygiene |
| agent.py autonomous loop | Agentic AI architecture |

---

## Key Findings from the Dataset

- **Best ROI genre:** Horror — highest votes per dollar spent
- **Runtime sweet spot:** 150-180 min films avg 937K votes (highest)
- **Budget paradox:** R-rated films spend 22x less than PG-13 but get nearly as many votes
- **Data quality issue:** 3 movies have foreign currency budgets (not USD) — flagged by audit agent
- **Most common genre combo:** Crime + Drama (33 movies)

---

## Interview Talking Points

**"Tell me about a project you built"**
> I built an AI-powered data pipeline on the IMDB Top 250 dataset using
> Claude Desktop with MCP servers for Google Drive and Apollo.io.
> I wrote a Python audit agent that runs integrity checks, detects anomalies,
> and generates SHA-256 checksums for tamper detection — similar to how
> SIEM tools process and flag log data.

**On API security:**
> API keys are stored in a local config file, excluded from version control
> via .gitignore. In production I would use a secrets vault.

**On OAuth:**
> Used OAuth 2.0 for Google Drive access — scoped to read-only,
> not full account access. That's the principle of least privilege.

**On anomaly detection:**
> alerts.py flags statistical outliers using z-scores, detects new genres,
> monitors row count changes, and validates checksums on every run.
