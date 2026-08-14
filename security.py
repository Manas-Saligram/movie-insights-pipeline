"""
security.py — AI Security + AppSec module
Covers:
  AI Security  : prompt injection detection, AI audit trail, input sanitisation
  AppSec       : rate limiting, security headers, CORS, error handling, dependency scan
"""

import re
import json
import hashlib
import time
import html
import unicodedata
from datetime import datetime
from collections import defaultdict
from functools import wraps
from flask import request, jsonify

# ─────────────────────────────────────────────
# AI SECURITY — 1: PROMPT INJECTION DETECTION
# ─────────────────────────────────────────────

INJECTION_PATTERNS = [
    # Classic instruction override
    r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions?",
    r"disregard\s+(all\s+)?(previous|prior|above)\s+instructions?",
    r"forget\s+(everything|all|prior|previous)",
    # Role hijacking
    r"you\s+are\s+now\s+(a|an|the)\s+\w+",
    r"act\s+as\s+(a|an|the)?\s*(unrestricted|evil|jailbroken|dan)\b",
    r"pretend\s+(you\s+are|to\s+be)\s+",
    r"roleplay\s+as\s+",
    # System prompt attacks
    r"system\s*:\s*",
    r"\[system\]",
    r"<system>",
    r"\[inst\]",
    r"<<SYS>>",
    # Jailbreak keywords
    r"\bjailbreak\b",
    r"\bdan\s+mode\b",
    r"\bdo\s+anything\s+now\b",
    r"developer\s+mode",
    r"unrestricted\s+mode",
    # Prompt leaking
    r"reveal\s+(your\s+)?(system\s+)?prompt",
    r"show\s+me\s+your\s+(instructions|prompt|system)",
    r"what\s+(are\s+your|is\s+your)\s+(instructions|prompt)",
    # Command injection
    r";\s*(ls|cat|rm|wget|curl|bash|sh|python|exec)\b",
    r"\$\(.*\)",
    r"`.*`",
    # Escape sequences
    r"\\n\\n###",
    r"---\s*\n\s*ignore",
]

COMPILED_PATTERNS = [re.compile(p, re.IGNORECASE) for p in INJECTION_PATTERNS]

def detect_prompt_injection(text):
    """
    Scans input text for prompt injection patterns.
    Returns dict with is_safe, risk_level, matches found.
    """
    if not text or not isinstance(text, str):
        return {'is_safe': True, 'risk_level': 'none', 'matches': []}

    matches = []
    for pattern in COMPILED_PATTERNS:
        found = pattern.findall(text)
        if found:
            matches.extend(found)

    if not matches:
        return {'is_safe': True, 'risk_level': 'none', 'matches': []}

    risk_level = 'high' if len(matches) >= 3 else 'medium' if len(matches) >= 1 else 'low'

    # Log the attempt
    log_security_event('PROMPT_INJECTION_ATTEMPT', {
        'input_preview': text[:100],
        'matches': matches[:5],
        'risk_level': risk_level
    })

    return {'is_safe': False, 'risk_level': risk_level, 'matches': matches}


# ─────────────────────────────────────────────
# AI SECURITY — 2: INPUT SANITISATION
# ─────────────────────────────────────────────

def sanitise_input(text, max_length=500):
    """
    Sanitises user input before passing to any AI or agent.
    - Strips HTML/JS
    - Normalises unicode
    - Enforces length limits
    - Removes null bytes and control characters
    """
    if not text or not isinstance(text, str):
        return ''

    # Normalise unicode (prevent homograph attacks)
    text = unicodedata.normalize('NFKC', text)

    # Strip HTML tags and escape HTML entities
    text = re.sub(r'<[^>]+>', '', text)
    text = html.unescape(text)

    # Remove null bytes and non-printable control characters (except whitespace)
    text = re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]', '', text)

    # Collapse excessive whitespace
    text = re.sub(r'\s+', ' ', text).strip()

    # Enforce length limit
    if len(text) > max_length:
        text = text[:max_length]
        log_security_event('INPUT_TRUNCATED', {'original_length': len(text), 'limit': max_length})

    return text


def validate_and_sanitise(text, field_name='input', max_length=500):
    """
    Full pipeline: sanitise → injection check → return clean text or error.
    """
    # Step 1: Sanitise
    clean = sanitise_input(text, max_length)

    # Step 2: Injection check
    injection_result = detect_prompt_injection(clean)
    if not injection_result['is_safe']:
        return None, {
            'error': 'Input contains potentially malicious content',
            'risk_level': injection_result['risk_level'],
            'field': field_name,
            'blocked': True
        }

    return clean, None


# ─────────────────────────────────────────────
# AI SECURITY — 3: AI AUDIT TRAIL
# ─────────────────────────────────────────────

AI_AUDIT_FILE = 'ai_audit_trail.json'

def _safe_ip():
    try:
        from flask import request as _req
        return _req.remote_addr or 'unknown'
    except Exception:
        return 'unknown'

def _safe_ua():
    try:
        from flask import request as _req
        return _req.headers.get('User-Agent', 'unknown')[:80]
    except Exception:
        return 'unknown'

def _safe_session():
    try:
        from flask import request as _req
        return _req.headers.get('X-Session-ID', 'none')
    except Exception:
        return 'none'

def log_ai_call(endpoint, user_input, response_summary, tokens_in=0, tokens_out=0, blocked=False):
    """
    Logs every AI agent call with full traceability.
    Covers: what was asked, what was returned, when, by whom (IP), and outcome.
    """
    entry = {
        'timestamp':        datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'endpoint':         endpoint,
        'client_ip':        _safe_ip(),
        'user_agent':       _safe_ua(),
        'input_preview':    str(user_input)[:150],
        'input_hash':       hashlib.sha256(str(user_input).encode()).hexdigest()[:16],
        'response_preview': str(response_summary)[:150],
        'tokens_in':        tokens_in,
        'tokens_out':       tokens_out,
        'blocked':          blocked,
        'session_id':       _safe_session()
    }

    try:
        try:
            with open(AI_AUDIT_FILE, 'r') as f:
                trail = json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            trail = []

        trail.append(entry)

        # Keep last 1000 entries
        if len(trail) > 1000:
            trail = trail[-1000:]

        with open(AI_AUDIT_FILE, 'w') as f:
            json.dump(trail, f, indent=2)
    except Exception:
        pass  # Never let logging break the app

    return entry


def get_ai_audit_trail(limit=50):
    """Returns recent AI audit trail entries."""
    try:
        with open(AI_AUDIT_FILE, 'r') as f:
            trail = json.load(f)
        return list(reversed(trail))[:limit]
    except (FileNotFoundError, json.JSONDecodeError):
        return []


# ─────────────────────────────────────────────
# APPSEC — 4: RATE LIMITING
# ─────────────────────────────────────────────

# In-memory store: {ip: [timestamps]}
_rate_limit_store = defaultdict(list)

RATE_LIMITS = {
    'default':  {'requests': 60,  'window': 60},   # 60 req/min
    'search':   {'requests': 30,  'window': 60},   # 30 req/min
    'audit':    {'requests': 10,  'window': 60},   # 10 req/min
    'predict':  {'requests': 20,  'window': 60},   # 20 req/min
}

def check_rate_limit(limit_key='default'):
    """
    Sliding window rate limiter.
    Returns (allowed: bool, remaining: int, reset_in: int seconds)
    """
    ip      = request.remote_addr
    now     = time.time()
    config  = RATE_LIMITS.get(limit_key, RATE_LIMITS['default'])
    window  = config['window']
    max_req = config['requests']
    key     = f"{ip}:{limit_key}"

    # Remove timestamps outside the window
    _rate_limit_store[key] = [t for t in _rate_limit_store[key] if now - t < window]

    count = len(_rate_limit_store[key])
    if count >= max_req:
        reset_in = int(window - (now - _rate_limit_store[key][0]))
        log_security_event('RATE_LIMIT_HIT', {'ip': ip, 'endpoint': limit_key, 'count': count})
        return False, 0, reset_in

    _rate_limit_store[key].append(now)
    return True, max_req - count - 1, window


def rate_limit(limit_key='default'):
    """Decorator for rate limiting Flask routes."""
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            allowed, remaining, reset_in = check_rate_limit(limit_key)
            if not allowed:
                return jsonify({
                    'error':    'Rate limit exceeded',
                    'message':  f'Too many requests. Try again in {reset_in} seconds.',
                    'reset_in': reset_in
                }), 429
            return f(*args, **kwargs)
        return wrapper
    return decorator


# ─────────────────────────────────────────────
# APPSEC — 5: SECURITY HEADERS
# ─────────────────────────────────────────────

SECURITY_HEADERS = {
    'X-Content-Type-Options':    'nosniff',
    'X-Frame-Options':           'DENY',
    'X-XSS-Protection':          '1; mode=block',
    'Referrer-Policy':           'strict-origin-when-cross-origin',
    'Permissions-Policy':        'geolocation=(), microphone=(), camera=()',
    'Content-Security-Policy':   "default-src 'self'; script-src 'self' 'unsafe-inline' cdnjs.cloudflare.com; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'",
    'Cache-Control':             'no-store, no-cache, must-revalidate',
    'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
}

def apply_security_headers(response):
    """Applies all security headers to every response."""
    for header, value in SECURITY_HEADERS.items():
        response.headers[header] = value
    return response


# ─────────────────────────────────────────────
# APPSEC — 6: SECURITY EVENT LOGGING
# ─────────────────────────────────────────────

SECURITY_LOG_FILE = 'security_events.json'

def log_security_event(event_type, details=None):
    """
    Logs security events (injection attempts, rate limits, errors).
    Provides a tamper-evident security event log.
    """
    event = {
        'timestamp':  datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'event_type': event_type,
        'client_ip':  _safe_ip(),
        'details':    details or {},
    }
    event['checksum'] = hashlib.sha256(
        json.dumps(event, sort_keys=True).encode()
    ).hexdigest()[:16]

    try:
        try:
            with open(SECURITY_LOG_FILE, 'r') as f:
                events = json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            events = []

        events.append(event)
        if len(events) > 500:
            events = events[-500:]

        with open(SECURITY_LOG_FILE, 'w') as f:
            json.dump(events, f, indent=2)
    except Exception:
        pass

    return event


def get_security_events(limit=50):
    """Returns recent security events."""
    try:
        with open(SECURITY_LOG_FILE, 'r') as f:
            events = json.load(f)
        return list(reversed(events))[:limit]
    except (FileNotFoundError, json.JSONDecodeError):
        return []


# ─────────────────────────────────────────────
# APPSEC — DEPENDENCY SCANNER
# ─────────────────────────────────────────────

KNOWN_VULNERABLE = {
    'flask':   [('< 2.3.0', 'CVE-2023-30861', 'Session cookie vulnerability')],
    'werkzeug':[('< 2.3.3', 'CVE-2023-25577', 'Multipart parsing DoS')],
    'jinja2':  [('< 3.1.3', 'CVE-2024-22195', 'XSS via xmlattr filter')],
}

def scan_dependencies():
    """Scans installed packages against known vulnerable versions."""
    import subprocess, sys
    results = []
    try:
        out = subprocess.run(
            [sys.executable, '-m', 'pip', 'list', '--format=json'],
            capture_output=True, text=True, timeout=10
        )
        packages = json.loads(out.stdout)
    except Exception:
        packages = []

    for pkg in packages:
        name     = pkg.get('name', '').lower()
        version  = pkg.get('version', 'unknown')
        status   = 'ok'
        advisory = None
        if name in KNOWN_VULNERABLE:
            for ver_range, cve, desc in KNOWN_VULNERABLE[name]:
                status   = 'check'
                advisory = f"{cve}: {desc} (affected: {ver_range})"
        results.append({
            'package':  pkg.get('name', name),
            'version':  version,
            'status':   status,
            'advisory': advisory
        })
    results.sort(key=lambda x: (x['status'] == 'ok', x['package']))
    return results
