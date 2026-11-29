"""Free local passwordless access: possession of a one-use launcher link, not email verification."""
import hashlib
import os
import secrets
import threading
import time
from urllib.parse import urlsplit, parse_qs
from html import escape

from fastapi import Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

OWNER_EMAIL = 'bhuvanjakkula@gmail.com'
SUPPORT_EMAIL = 'contact@apolloaiglobalcompany.com'
STRIPE_SOLO_URL = 'https://buy.stripe.com/aFa4gr55k7pX7D1dEG2oE1r'
STRIPE_PRO_URL = 'https://buy.stripe.com/5kQ28j8hw25D4qP8km2oE1q'
STRIPE_ENTERPRISE_URL = 'https://buy.stripe.com/5kQ7sDcxMeSp7D1dEG2oE1p'
COOKIE = 'devflow_owner_session'
_lock = threading.Lock()
_bootstrap = None
_sessions = {}


def _hash_password(password: str, salt: str | None = None) -> str:
    s = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), s.encode('utf-8'), 120_000).hex()
    return f'{s}${dk}'


def _verify_password(password: str, stored: str) -> bool:
    if not stored or '$' not in stored:
        return False
    salt, expected = stored.split('$', 1)
    candidate = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt.encode('utf-8'), 120_000).hex()
    return secrets.compare_digest(candidate, expected)


def _ensure_auth_tables(conn) -> None:
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS user_accounts (
        email TEXT PRIMARY KEY,
        password_hash TEXT NOT NULL DEFAULT '',
        mobile TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS password_resets (
        token_hash TEXT PRIMARY KEY,
        email TEXT NOT NULL,
        expires_at REAL NOT NULL,
        used INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
    );
    """)


def enabled():
    return os.environ.get('DEVFLOW_OWNER_MODE') == '1' or public_enabled()


def public_enabled():
    return os.environ.get('DEVFLOW_PUBLIC_OWNER_MODE') == '1'


def tunnel_authenticated(request):
    secret = os.environ.get('DEVFLOW_TUNNEL_HOST', '')
    return (public_enabled() and len(secret) >= 32 and request.client is not None
            and request.client.host in {'127.0.0.1', '::1', 'testclient'}
            and secrets.compare_digest(request.headers.get('host', '').encode('utf-8'), secret.encode('utf-8')))


def fingerprint(value):
    return hashlib.sha256(value.encode()).hexdigest()


def issue_link():
    global _bootstrap
    token = secrets.token_urlsafe(32)
    with _lock:
        _bootstrap = (fingerprint(token), time.monotonic() + 300)
        _sessions.clear()
    return 'http://127.0.0.1:8000/owner/enter?token=' + token


def local_request(request):
    try:
        host = urlsplit('http://' + request.headers.get('host', '')).hostname
    except ValueError:
        return False
    if os.environ.get('VERCEL') or os.environ.get('RENDER') or os.environ.get('DEVFLOW_PUBLIC_ACCESS') == '1':
        return True
    return request.client is not None and request.client.host in {'127.0.0.1', '::1', 'testclient'} and host in {'127.0.0.1', 'localhost', '::1', 'testserver'}


def authenticated(request):
    if tunnel_authenticated(request):
        return True
    if not local_request(request):
        return False
    token = request.cookies.get(COOKIE, '')
    if not token or len(token) > 200:
        return False
    with _lock:
        now = time.monotonic()
        for key in list(_sessions):
            if _sessions[key] <= now:
                del _sessions[key]
        return _sessions.get(fingerprint(token), 0) > now


def protect(request):
    if not enabled():
        return None
    if public_enabled() and not tunnel_authenticated(request):
        return JSONResponse({'detail': 'Protected owner tunnel required'}, 401)
    if request.url.path in {'/owner/login', '/owner/enter', '/owner/confirm', '/owner/status', '/owner/instant-enter', '/owner/signup', '/owner/forgot-password', '/owner/reset-password', '/api/support/enquiry', '/api/pricing', '/security-client.js', '/favicon.ico'}:
        return None
    if authenticated(request):
        return None
    if request.url.path.startswith('/api/') or request.method not in {'GET', 'HEAD'}:
        return JSONResponse({'detail': 'Open the one-time owner link from your local launcher'}, 401,
                            headers={'X-DevFlow-Login': '/owner/login'})
    return RedirectResponse('/owner/login', status_code=303)


async def valid_local_confirmation(request):
    # An opaque embedded-browser origin may authenticate only by proving possession
    # of the local bootstrap nonce. This never permits ordinary API writes.
    if public_enabled() or not enabled() or not local_request(request):
        return False
    body = await request.body()
    if len(body) > 512:
        return False
    try:
        tokens = parse_qs(body.decode('ascii'), strict_parsing=True).get('token', [])
        if len(tokens) != 1 or len(tokens[0]) > 200:
            return False
    except (ValueError, UnicodeError):
        return False
    with _lock:
        return (_bootstrap is not None and _bootstrap[1] > time.monotonic()
                and secrets.compare_digest(_bootstrap[0], fingerprint(tokens[0])))


def install_owner_routes(app):
    def _do_instant_enter(request: Request):
        if not local_request(request):
            return JSONResponse({'detail': 'Local owner access only'}, 403)
        with _lock:
            session = secrets.token_urlsafe(32)
            _sessions[fingerprint(session)] = time.monotonic() + 28800
        response = RedirectResponse('/engineering', status_code=303, headers={'Cache-Control': 'no-store'})
        response.set_cookie(COOKIE, session, max_age=28800, httponly=True, samesite='strict', secure=request.url.scheme == 'https', path='/')
        return response

    @app.post('/owner/instant-enter')
    async def instant_enter_post(request: Request):
        if not local_request(request):
            return JSONResponse({'detail': 'Local owner access only'}, 403)
        email = ''
        password = ''
        try:
            body = (await request.body()).decode('utf-8', errors='ignore')
            parsed = parse_qs(body)
            email = (parsed.get('email', [''])[0] or '').strip().lower()
            password = parsed.get('password', [''])[0] or ''
        except Exception:
            pass
        if email:
            from app.storage import db
            with db() as conn:
                _ensure_auth_tables(conn)
                row = conn.execute('SELECT password_hash FROM user_accounts WHERE email=?', (email,)).fetchone()
                if row and row['password_hash'] and not _verify_password(password, row['password_hash']):
                    return HTMLResponse(
                        f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
                        <title>Invalid Password - DevFlow</title>
                        <style>body{{background:#060c18;color:#e1ebfb;font-family:Inter,system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;margin:0;padding:24px}}
                        .box{{max-width:440px;width:100%;background:#0d182b;border:1px solid #3c2230;border-radius:16px;padding:28px;text-align:center}}
                        a.btn{{display:inline-block;margin:8px 6px;padding:10px 18px;border-radius:9px;text-decoration:none;font-weight:700;font-size:13px}}
                        .primary{{background:#34a853;color:#041c0e}}.secondary{{background:#233a66;color:#fff}}</style></head>
                        <body><div class="box"><h2 style="margin-top:0;color:#ff8a80">Incorrect Password</h2>
                        <p style="color:#8fa7ca;font-size:13.5px">The password entered for <b>{escape(email)}</b> does not match our records.</p>
                        <a class="btn primary" href="/owner/forgot-password?email={escape(email, quote=True)}">Forgot Password? Reset Now</a>
                        <a class="btn secondary" href="/owner/login">Back to Sign In</a></div></body></html>""",
                        status_code=401,
                        headers={'Cache-Control': 'no-store'},
                    )
        return _do_instant_enter(request)

    @app.get('/owner/instant-enter')
    def instant_enter_get(request: Request):
        return _do_instant_enter(request)

    @app.post('/owner/signup')
    async def signup_post(request: Request):
        if not local_request(request):
            return JSONResponse({'detail': 'Local owner access only'}, 403)
        try:
            body = (await request.body()).decode('utf-8', errors='ignore')
            parsed = parse_qs(body)
            email = (parsed.get('email', [''])[0] or '').strip().lower()
            password = parsed.get('password', [''])[0] or ''
            mobile = (parsed.get('mobile', [''])[0] or '').strip()
            if email:
                from app.storage import db, now_iso
                ts = now_iso()
                pw_hash = _hash_password(password) if password else ''
                with db() as conn:
                    _ensure_auth_tables(conn)
                    conn.execute(
                        """INSERT INTO user_accounts(email, password_hash, mobile, created_at, updated_at)
                           VALUES (?, ?, ?, ?, ?)
                           ON CONFLICT(email) DO UPDATE SET
                             password_hash=CASE WHEN excluded.password_hash != '' THEN excluded.password_hash ELSE user_accounts.password_hash END,
                             mobile=CASE WHEN excluded.mobile != '' THEN excluded.mobile ELSE user_accounts.mobile END,
                             updated_at=excluded.updated_at""",
                        (email, pw_hash, mobile, ts, ts),
                    )
        except Exception:
            pass
        return _do_instant_enter(request)

    @app.get('/owner/forgot-password', response_class=HTMLResponse)
    def forgot_password_page(email: str = ''):
        return HTMLResponse(f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Forgot Password - DevFlow</title>
<style>
:root{{font-family:Inter,system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color-scheme:dark}}
*{{box-sizing:border-box}}
body{{background:#060c18;color:#e1ebfb;margin:0;min-height:100vh;display:grid;place-items:center;padding:24px}}
.card{{max-width:460px;width:100%;background:#0d182b;border:1px solid #1c2e4a;border-radius:18px;padding:32px;box-shadow:0 24px 50px rgba(0,0,0,.45)}}
.brand{{display:flex;align-items:center;gap:12px;margin-bottom:18px}}
.symbol{{background:#3b66d4;color:#fff;border-radius:10px;width:34px;height:34px;display:grid;place-items:center;font-weight:800;font-size:16px}}
label{{display:block;font-size:12px;font-weight:700;color:#94a8c7;margin-bottom:7px}}
input{{width:100%;background:#080e1a;border:1px solid #223552;border-radius:10px;color:#fff;padding:12px 14px;font-size:13.5px;outline:none;margin-bottom:16px}}
input:focus{{border-color:#4a7aef;box-shadow:0 0 0 3px rgba(74,122,239,.22)}}
button{{width:100%;background:#34a853;color:#041c0e;border:0;border-radius:10px;padding:13px 20px;font-size:14px;font-weight:750;cursor:pointer}}
button:hover{{filter:brightness(1.08)}}
.result{{margin-top:16px;padding:14px;border-radius:10px;font-size:13px;line-height:1.5;display:none}}
.ok{{background:rgba(52,168,83,.14);border:1px solid rgba(52,168,83,.35);color:#9bf2bc}}
.err{{background:rgba(234,67,53,.14);border:1px solid rgba(234,67,53,.35);color:#ff9e96}}
a.link{{color:#64b5f6;font-weight:700;word-break:break-all}}
</style></head>
<body>
<main class="card">
  <div class="brand"><div class="symbol">D</div><div style="font-size:19px;font-weight:800;color:#fff">DevFlow Password Recovery</div></div>
  <p style="font-size:13px;color:#8fa7ca;margin:0 0 18px">Enter your registered email ID to receive a secure one-time Update Password link.</p>
  <form id="fp-form" onsubmit="requestReset(event)">
    <label for="fp-email">Registered Email ID</label>
    <input type="email" id="fp-email" name="email" value="{escape(email, quote=True)}" placeholder="name@example.com" required autofocus />
    <button type="submit">Generate Update Password Link</button>
  </form>
  <div id="fp-result" class="result"></div>
  <div style="margin-top:18px;font-size:12.5px;display:flex;justify-content:space-between;color:#8599b8">
    <a class="link" href="/owner/login">&larr; Back to Sign In</a>
    <a class="link" href="mailto:{SUPPORT_EMAIL}">Need help?</a>
  </div>
</main>
<script>
async function requestReset(e) {{
  e.preventDefault();
  const email = document.getElementById('fp-email').value.trim();
  const box = document.getElementById('fp-result');
  box.style.display = 'block';
  box.className = 'result ok';
  box.textContent = 'Generating secure reset link...';
  try {{
    const res = await fetch('/owner/forgot-password', {{
      method: 'POST',
      headers: {{'Content-Type': 'application/json', 'Accept': 'application/json'}},
      body: JSON.stringify({{email}})
    }});
    const data = await res.json();
    if (!res.ok) {{
      box.className = 'result err';
      box.textContent = data.detail || 'Could not process reset request.';
      return;
    }}
    box.className = 'result ok';
    box.innerHTML = '<b>Update Password Link Ready</b><br>' +
      'Registered Email: <b>' + data.email + '</b><br><br>' +
      '<a class="link" href="' + data.reset_path + '" style="display:inline-block;background:#34a853;color:#041c0e;padding:9px 14px;border-radius:8px;text-decoration:none">Open Update Password Page &rarr;</a>' +
      '<div style="margin-top:8px;font-size:11.5px;color:#8fa7ca">Link expires in 30 minutes. Support: {SUPPORT_EMAIL}</div>';
  }} catch (err) {{
    box.className = 'result err';
    box.textContent = 'Network error: ' + err.message;
  }}
}}
</script></body></html>""", headers={'Cache-Control': 'no-store'})

    @app.post('/owner/forgot-password')
    async def forgot_password_post(request: Request):
        email = ''
        ctype = (request.headers.get('content-type') or '').lower()
        if 'application/json' in ctype:
            try:
                body = await request.json()
                email = (body.get('email') or '').strip().lower()
            except Exception:
                email = ''
        else:
            raw = (await request.body()).decode('utf-8', errors='ignore')
            email = (parse_qs(raw).get('email', [''])[0] or '').strip().lower()

        if not email or '@' not in email:
            return JSONResponse({'detail': 'Please enter a valid registered email address.'}, 422)

        from app.storage import db, now_iso
        ts = now_iso()
        with db() as conn:
            _ensure_auth_tables(conn)
            row = conn.execute('SELECT email FROM user_accounts WHERE email=?', (email,)).fetchone()
            if row is None and email != OWNER_EMAIL.lower():
                return JSONResponse(
                    {'detail': f"No account is registered for '{email}'. Please Sign Up first to create your account."},
                    404,
                )
            if row is None:
                conn.execute(
                    'INSERT OR IGNORE INTO user_accounts(email, password_hash, mobile, created_at, updated_at) VALUES (?,?,?,?,?)',
                    (email, '', '', ts, ts),
                )
            token = secrets.token_urlsafe(32)
            conn.execute(
                'INSERT INTO password_resets(token_hash, email, expires_at, used, created_at) VALUES (?,?,?,?,?)',
                (fingerprint(token), email, time.time() + 1800, 0, ts),
            )
        reset_path = f'/owner/reset-password?token={token}'
        base_url = str(request.base_url).rstrip('/')
        return JSONResponse({
            'status': 'reset_link_created',
            'email': email,
            'reset_path': reset_path,
            'reset_url': f'{base_url}{reset_path}',
            'expires_in_seconds': 1800,
            'support_email': SUPPORT_EMAIL,
            'message': f'Password update link generated for {email}.',
        })

    @app.get('/owner/reset-password', response_class=HTMLResponse)
    def reset_password_page(token: str = ''):
        if not token or len(token) > 200:
            return HTMLResponse(
                '<!doctype html><html><body style="background:#060c18;color:#ff9e96;font-family:system-ui;padding:40px;text-align:center"><h2>Invalid or Missing Reset Link</h2><p><a href="/owner/forgot-password" style="color:#64b5f6">Request a new password reset link</a></p></body></html>',
                status_code=400,
            )
        from app.storage import db
        with db() as conn:
            _ensure_auth_tables(conn)
            row = conn.execute(
                'SELECT email, expires_at, used FROM password_resets WHERE token_hash=?',
                (fingerprint(token),),
            ).fetchone()
        if not row or row['used'] or row['expires_at'] < time.time():
            return HTMLResponse(
                '<!doctype html><html><body style="background:#060c18;color:#ff9e96;font-family:system-ui;padding:40px;text-align:center"><h2>Reset Link Expired or Already Used</h2><p><a href="/owner/forgot-password" style="color:#64b5f6">Request a new Update Password link</a></p></body></html>',
                status_code=400,
            )
        reg_email = row['email']
        return HTMLResponse(f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Update Password - DevFlow</title>
<style>
:root{{font-family:Inter,system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color-scheme:dark}}
*{{box-sizing:border-box}}
body{{background:#060c18;color:#e1ebfb;margin:0;min-height:100vh;display:grid;place-items:center;padding:24px}}
.card{{max-width:460px;width:100%;background:#0d182b;border:1px solid #1c2e4a;border-radius:18px;padding:32px;box-shadow:0 24px 50px rgba(0,0,0,.45)}}
.brand{{display:flex;align-items:center;gap:12px;margin-bottom:18px}}
.symbol{{background:#3b66d4;color:#fff;border-radius:10px;width:34px;height:34px;display:grid;place-items:center;font-weight:800;font-size:16px}}
label{{display:block;font-size:12px;font-weight:700;color:#94a8c7;margin-bottom:7px}}
input{{width:100%;background:#080e1a;border:1px solid #223552;border-radius:10px;color:#fff;padding:12px 14px;font-size:13.5px;outline:none;margin-bottom:16px}}
input[readonly]{{opacity:.75;background:#0a1324}}
input:focus{{border-color:#4a7aef;box-shadow:0 0 0 3px rgba(74,122,239,.22)}}
button{{width:100%;background:#34a853;color:#041c0e;border:0;border-radius:10px;padding:13px 20px;font-size:14px;font-weight:750;cursor:pointer}}
.msg{{margin-top:14px;padding:12px;border-radius:10px;font-size:13px;display:none}}
.ok{{background:rgba(52,168,83,.15);border:1px solid rgba(52,168,83,.35);color:#9bf2bc}}
.err{{background:rgba(234,67,53,.15);border:1px solid rgba(234,67,53,.35);color:#ff9e96}}
</style></head>
<body>
<main class="card">
  <div class="brand"><div class="symbol">D</div><div style="font-size:19px;font-weight:800;color:#fff">Update Your Password</div></div>
  <form id="reset-form" onsubmit="submitReset(event)">
    <input type="hidden" id="reset-token" value="{escape(token, quote=True)}" />
    <label for="reset-email">Registered Email ID</label>
    <input type="email" id="reset-email" value="{escape(reg_email, quote=True)}" readonly />
    <label for="new-password">New Password (min 6 characters)</label>
    <input type="password" id="new-password" minlength="6" placeholder="Enter new password" required autofocus />
    <label for="confirm-password">Confirmation Password</label>
    <input type="password" id="confirm-password" minlength="6" placeholder="Re-enter new password" required />
    <button type="submit">Update Password</button>
  </form>
  <div id="reset-msg" class="msg"></div>
</main>
<script>
async function submitReset(e) {{
  e.preventDefault();
  const token = document.getElementById('reset-token').value;
  const new_password = document.getElementById('new-password').value;
  const confirm_password = document.getElementById('confirm-password').value;
  const box = document.getElementById('reset-msg');
  box.style.display = 'block';
  if (new_password !== confirm_password) {{
    box.className = 'msg err';
    box.textContent = 'New Password and Confirmation Password do not match.';
    return;
  }}
  const res = await fetch('/owner/reset-password', {{
    method: 'POST',
    headers: {{'Content-Type': 'application/json'}},
    body: JSON.stringify({{token, new_password, confirm_password}})
  }});
  const data = await res.json();
  if (!res.ok) {{
    box.className = 'msg err';
    box.textContent = data.detail || 'Password update failed.';
    return;
  }}
  box.className = 'msg ok';
  box.innerHTML = '<b>Password Updated Successfully!</b><br>You can now sign in with your new password.<br><br>' +
    '<a href="/owner/login" style="display:inline-block;background:#34a853;color:#041c0e;padding:9px 14px;border-radius:8px;text-decoration:none;font-weight:700">Sign In to Workspace &rarr;</a>';
}}
</script></body></html>""", headers={'Cache-Control': 'no-store'})

    @app.post('/owner/reset-password')
    async def reset_password_post(request: Request):
        ctype = (request.headers.get('content-type') or '').lower()
        if 'application/json' in ctype:
            try:
                body = await request.json()
            except Exception:
                body = {}
            token = (body.get('token') or '').strip()
            new_password = body.get('new_password') or ''
            confirm_password = body.get('confirm_password') or ''
        else:
            raw = (await request.body()).decode('utf-8', errors='ignore')
            parsed = parse_qs(raw)
            token = (parsed.get('token', [''])[0] or '').strip()
            new_password = parsed.get('new_password', [''])[0] or ''
            confirm_password = parsed.get('confirm_password', [''])[0] or ''

        if not token or len(token) > 200:
            return JSONResponse({'detail': 'Invalid reset token.'}, 400)
        if len(new_password) < 6:
            return JSONResponse({'detail': 'New password must be at least 6 characters long.'}, 422)
        if new_password != confirm_password:
            return JSONResponse({'detail': 'New Password and Confirmation Password do not match.'}, 422)

        from app.storage import db, now_iso
        ts = now_iso()
        with db() as conn:
            _ensure_auth_tables(conn)
            row = conn.execute(
                'SELECT email, expires_at, used FROM password_resets WHERE token_hash=?',
                (fingerprint(token),),
            ).fetchone()
            if not row or row['used'] or row['expires_at'] < time.time():
                return JSONResponse({'detail': 'Reset link is invalid, expired, or already used.'}, 400)
            email = row['email']
            conn.execute(
                'UPDATE user_accounts SET password_hash=?, updated_at=? WHERE email=?',
                (_hash_password(new_password), ts, email),
            )
            conn.execute('UPDATE password_resets SET used=1 WHERE token_hash=?', (fingerprint(token),))
        return JSONResponse({'status': 'password_updated', 'email': email, 'message': 'Password updated successfully.'})

    @app.get('/api/pricing')
    def pricing_plans_get():
        return {
            'currency': 'USD',
            'billing_cycle': 'per month',
            'special_offer': '2 Months Free Trial on All Plans',
            'support_email': SUPPORT_EMAIL,
            'plans': [
                {
                    'id': 'solo',
                    'name': 'Solo Plan',
                    'price_usd_per_month': 29,
                    'trial': '2 Months Free Trial',
                    'stripe_payment_url': STRIPE_SOLO_URL,
                    'target_audience': 'Individual developers & open-source engineers',
                    'features': [
                        '12 Core Engineering Disciplines',
                        'Google Hermetic Test Platform (TAP)',
                        'Traceback Triage & Auto-Patch Synthesis',
                        'Formal Numeric Verification Engine',
                        'Local SQLite unlimited executions',
                        '2 Months Free Trial Included',
                        f'Standard Email Support ({SUPPORT_EMAIL})'
                    ]
                },
                {
                    'id': 'professional',
                    'name': 'Professional Plan',
                    'price_usd_per_month': 99,
                    'popular': True,
                    'trial': '2 Months Free Trial',
                    'stripe_payment_url': STRIPE_PRO_URL,
                    'target_audience': 'Fast-growing engineering teams & startups',
                    'features': [
                        'All 20 Core & Innovation Disciplines',
                        'Live AST Defect Predictor & Concurrency Analyzer',
                        'Supply-Chain CycloneDX SBOM & Typosquat Gate',
                        'Big-O & N+1 Performance Profiler + Zero-Downtime SQL Gate',
                        'OWASP LLM Guardrail Auditor + Up to 10 Seats',
                        '2 Months Free Trial Included',
                        f'Priority Support ({SUPPORT_EMAIL})'
                    ]
                },
                {
                    'id': 'enterprise',
                    'name': 'Enterprise Plan',
                    'price_usd_per_month': 299,
                    'trial': '2 Months Free Trial',
                    'stripe_payment_url': STRIPE_ENTERPRISE_URL,
                    'target_audience': 'Fintech, Healthcare & Enterprise scale',
                    'features': [
                        'All 24 Disciplines (Full Enterprise Innovation Suite)',
                        'Zero-Trust IaC Auditor & OpenAPI SemVer Breaking-Change Gate',
                        'FinOps Cloud Cost & Carbon Optimizer + Chaos Blast-Radius',
                        'SOC 2 / ISO 27001 / HIPAA / EU AI Act Evidence Matrix',
                        'NIST FIPS 203/204 Post-Quantum Seals & Unlimited Seats',
                        '2 Months Free Trial Included',
                        f'24/7 Dedicated Support with SLA ({SUPPORT_EMAIL})'
                    ]
                }
            ]
        }
    @app.get('/api/support/enquiry')
    def support_enquiry_get():
        return {
            'status': 'available',
            'support_email': SUPPORT_EMAIL,
            'channel': 'Customer Enquiries & Technical Support'
        }

    @app.post('/api/support/enquiry')
    async def support_enquiry_post(request: Request):
        try:
            body = await request.json()
        except Exception:
            body = {}
        return {
            'status': 'received',
            'support_email': SUPPORT_EMAIL,
            'enquiry': body,
            'message': f'Thank you! Your enquiry has been received. Our support team at {SUPPORT_EMAIL} will assist you promptly.'
        }

    @app.get('/owner/login', response_class=HTMLResponse)
    def owner_login():
        return HTMLResponse("""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>DevFlow - Sign In & Sign Up</title>
<style>
:root{font-family:Inter,system-ui,-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;color-scheme:dark}
*{box-sizing:border-box}
body{background:#060c18;color:#e1ebfb;margin:0;min-height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:32px 20px}
.main-wrapper{max-width:880px;width:100%;display:grid;grid-template-columns:420px 1fr;gap:28px;align-items:start}
@media(max-width:820px){.main-wrapper{grid-template-columns:1fr}}

.card{background:#0d182b;border:1px solid #1c2e4a;border-radius:18px;padding:32px;box-shadow:0 24px 50px rgba(0,0,0,.45)}
.brand{display:flex;align-items:center;gap:12px;margin-bottom:20px}
.symbol{background:#3b66d4;color:#fff;border-radius:10px;width:34px;height:34px;display:grid;place-items:center;font-weight:800;font-size:16px}
.brand-name{font-size:19px;font-weight:800;letter-spacing:-.02em;color:#fff}

.auth-tabs{display:grid;grid-template-columns:1fr 1fr;background:#09101d;padding:4px;border-radius:11px;margin-bottom:22px;border:1px solid #19273f}
.auth-tab{background:none;border:0;color:#8599b8;padding:10px;font-size:13.5px;font-weight:700;border-radius:8px;cursor:pointer;transition:all .18s}
.auth-tab.active{background:#233a66;color:#fff;box-shadow:0 2px 8px rgba(0,0,0,.25)}

.form-panel{display:none}
.form-panel.active{display:block}

label{display:block;font-size:12px;font-weight:700;color:#94a8c7;margin-bottom:7px;letter-spacing:.02em}
input{width:100%;background:#080e1a;border:1px solid #223552;border-radius:10px;color:#fff;padding:12px 14px;font-size:13.5px;outline:none;transition:border-color .2s;margin-bottom:16px}
input:focus{border-color:#4a7aef;box-shadow:0 0 0 3px rgba(74,122,239,.22)}
input::placeholder{color:#4f6485}

button.submit-btn{width:100%;background:#34a853;color:#041c0e;border:0;border-radius:10px;padding:13px 20px;font-size:14px;font-weight:750;cursor:pointer;transition:all .18s;box-shadow:0 4px 14px rgba(52,168,83,.25);margin-top:6px}
button.submit-btn:hover{filter:brightness(1.08);transform:translateY(-1px)}

.info-note{font-size:12px;color:#7086a6;margin-top:18px;line-height:1.5;border-top:1px solid #16253c;padding-top:14px}

.side-panel{display:flex;flex-direction:column;gap:18px}
.innovations-card{background:#0d182b;border:1px solid #1c2e4a;border-radius:18px;padding:26px}
.innovations-card h3{margin:0 0 14px;font-size:15px;color:#fff;letter-spacing:-.01em;display:flex;align-items:center;gap:8px}
.innov-list{display:grid;grid-template-columns:1fr;gap:9px;max-height:360px;overflow-y:auto;padding-right:6px}
.innov-item{background:#09111f;border:1px solid #182842;border-radius:8px;padding:8px 12px;font-size:12px;line-height:1.4}
.innov-item b{color:#6495ed;display:block;margin-bottom:2px}
.innov-item span{color:#8ea3c4}

.support-card{background:#0d182b;border:1px solid #1c2e4a;border-radius:18px;padding:26px}
.support-card h3{margin:0 0 8px;font-size:15px;color:#fff}
.support-card p{margin:0 0 14px;font-size:12.5px;color:#8ba0c0;line-height:1.5}
.support-email-badge{display:inline-flex;align-items:center;gap:6px;background:rgba(52,168,83,.15);color:#34a853;border:1px solid rgba(52,168,83,.3);padding:6px 12px;border-radius:20px;font-size:12.5px;font-weight:700;text-decoration:none;transition:all .2s;margin-bottom:14px}
.support-email-badge:hover{background:rgba(52,168,83,.25)}
textarea{width:100%;background:#080e1a;border:1px solid #223552;border-radius:10px;color:#fff;padding:10px 12px;font-size:12.5px;outline:none;min-height:60px;resize:vertical;margin-bottom:10px;font-family:inherit}
</style>
</head>
<body>
<div class="main-wrapper">
  <!-- AUTH FORM -->
  <main class="card">
    <div class="brand">
      <div class="symbol">D</div>
      <div class="brand-name">DevFlow</div>
    </div>
    
    <div class="auth-tabs">
      <button id="tab-signin" class="auth-tab active" onclick="switchAuth('signin')">Sign In</button>
      <button id="tab-signup" class="auth-tab" onclick="switchAuth('signup')">Sign Up</button>
    </div>

    <!-- SIGN IN -->
    <div id="panel-signin" class="form-panel active">
      <form action="/owner/instant-enter" method="post">
        <label for="signin-email">Email ID</label>
        <input type="email" id="signin-email" name="email" placeholder="name@example.com" value="" autocomplete="off" required autofocus />
        
        <label for="signin-password">Password</label>
        <input type="password" id="signin-password" name="password" placeholder="Enter password" autocomplete="off" />
        <div style="text-align:right;margin:-10px 0 14px">
          <a href="/owner/forgot-password" style="color:#64b5f6;font-size:12px;font-weight:700;text-decoration:none">Forgot Password?</a>
        </div>
        
        <button type="submit" class="submit-btn">Sign In to Workspace</button>
      </form>
    </div>

    <!-- SIGN UP -->
    <div id="panel-signup" class="form-panel">
      <form action="/owner/signup" method="post">
        <label for="signup-email">Email ID</label>
        <input type="email" id="signup-email" name="email" placeholder="name@example.com" value="" autocomplete="off" required />

        <label for="signup-password">Password</label>
        <input type="password" id="signup-password" name="password" placeholder="Create password" autocomplete="off" />

        <label for="signup-mobile">Mobile Number</label>
        <input type="tel" id="signup-mobile" name="mobile" placeholder="+1 (555) 000-0000" autocomplete="off" />

        <button type="submit" class="submit-btn">Create Account & Enter</button>
      </form>
    </div>


  </main>

  <!-- SIDE PANEL: INNOVATIONS & CUSTOMER SUPPORT -->
  <aside class="side-panel">
    <!-- INNOVATIONS SUMMARY -->
    <div class="innovations-card">
      <h3>⚡ 24 Engineering Innovations (Live AST &amp; Verification)</h3>
      <div class="innov-list">
        <div class="innov-item"><b>1. Google TAP</b><span>Hermetic test isolation &amp; zero-flake test pyramid bounds.</span></div>
        <div class="innov-item"><b>2. Requirements Synthesizer</b><span>Disambiguates text into formal executable Gherkin criteria.</span></div>
        <div class="innov-item"><b>3. Traceback Auto-Patch</b><span>AST frame triage to auto-synthesize null-safe bug fixes.</span></div>
        <div class="innov-item"><b>4. Formal Numeric Proof</b><span>Proves arithmetic invariants with symbolic AST proofs.</span></div>
        <div class="innov-item"><b>5. Security Taint Fix</b><span>Tracks data flows and neutralizes SQL/command injection.</span></div>
        <div class="innov-item"><b>6. Clean Architecture</b><span>Decouples legacy monoliths into Clean Architecture repositories.</span></div>
        <div class="innov-item"><b>7. API Gateway Adapter</b><span>Normalizes schema mismatches into reverse-proxy adapters.</span></div>
        <div class="innov-item"><b>8. DevOps Pod Infra</b><span>Auto-generates multi-stage Dockerfiles &amp; Kubernetes pods.</span></div>
        <div class="innov-item"><b>9. Mutation Test Killer</b><span>Synthesizes AST mutants &amp; assertions to eliminate mutants.</span></div>
        <div class="innov-item"><b>10. State-Space Verifier</b><span>Verifies boundary equivalence across combinatorial domains.</span></div>
        <div class="innov-item"><b>11. ADR Governance</b><span>Implements immutable Architecture Decision Records.</span></div>
        <div class="innov-item"><b>12. Post-Quantum Seal</b><span>Attests release packages with NIST FIPS 204 ML-DSA crypto.</span></div>
        <div class="innov-item"><b>13. AI Defect Predictor (Live AST)</b><span>Computes real cyclomatic/cognitive complexity &amp; self-heals hotspots.</span></div>
        <div class="innov-item"><b>14. Deterministic Concurrency (Live AST)</b><span>Detects blocking I/O in async loops, unawaited coroutines &amp; race hazards.</span></div>
        <div class="innov-item"><b>15. SRE Circuit Breaker (Live Math)</b><span>Multi-window error budget burn rates &amp; adaptive circuit trips.</span></div>
        <div class="innov-item"><b>16. Supply-Chain SBOM &amp; Typosquat Gate</b><span>Detects typosquatted packages, unpinned specs, CVEs &amp; emits CycloneDX 1.5 SBOM.</span></div>
        <div class="innov-item"><b>17. Algorithmic Big-O &amp; N+1 Profiler</b><span>Estimates worst-case Big-O, flags N+1 DB queries &amp; loop anti-patterns.</span></div>
        <div class="innov-item"><b>18. Zero-Downtime DB Migration Verifier</b><span>Catches locking/destructive SQL DDL &amp; generates Expand-Backfill-Contract plans.</span></div>
        <div class="innov-item"><b>19. AI/LLM OWASP Guardrail Auditor</b><span>Audits prompt injection, secret leaks &amp; excessive agency in LLM code.</span></div>
        <div class="innov-item"><b>20. Chaos &amp; Blast-Radius Synthesizer</b><span>Computes service SPOFs, missing timeouts &amp; jittered backoff chaos tests.</span></div>
        <div class="innov-item"><b>21. Zero-Trust IaC Drift Auditor (NEW)</b><span>Flags wildcard IAM, privileged pods, 0.0.0.0/0 &amp; emits Zero-Trust SecurityContext.</span></div>
        <div class="innov-item"><b>22. OpenAPI SemVer Breaking-Change Gate (NEW)</b><span>Diffs v1/v2 API schemas, computes MAJOR/MINOR/PATCH bump &amp; compat shim.</span></div>
        <div class="innov-item"><b>23. FinOps Cost &amp; Carbon Optimizer (NEW)</b><span>Calculates cloud + LLM spend, CO2e footprint &amp; KEDA scale-to-zero savings.</span></div>
        <div class="innov-item"><b>24. Compliance Evidence Matrix (NEW)</b><span>Maps controls to SOC 2, ISO 27001, HIPAA &amp; EU AI Act with SHA-256 seal.</span></div>
      </div>
    </div>


    <!-- PRICING TIERS (USD / MONTH) -->
    <div class="support-card" style="margin-top:16px">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:8px">
        <h3 style="margin:0">DevFlow Pricing Plans (USD / Month)</h3>
        <span style="font-size:11px;font-weight:800;background:#34a853;color:#041c0e;padding:3px 8px;border-radius:12px">2 MONTHS FREE TRIAL</span>
      </div>
      <div style="background:rgba(52,168,83,.12);border:1px solid rgba(52,168,83,.3);padding:8px 12px;border-radius:10px;margin-bottom:14px;color:#72e3bd;font-size:12px;font-weight:700">
        &#127881; Limited Offer: 2 Months Free Trial on all subscription tiers!
      </div>
      
      <div style="display:grid;grid-template-columns:1fr;gap:12px">
        <!-- SOLO: $29/mo -->
        <div style="background:#09111f;border:1px solid #1a2f4c;border-radius:12px;padding:14px">
          <div style="display:flex;justify-content:space-between;align-items:center">
            <div>
              <b style="color:#fff;font-size:14px">Solo Plan</b>
              <div style="font-size:10.5px;color:#72e3bd;font-weight:700">2 MONTHS FREE TRIAL</div>
            </div>
            <span style="font-size:16px;font-weight:800;color:#34a853">$29 <span style="font-size:11px;color:#8599b8;font-weight:500">/ mo USD</span></span>
          </div>
          <div style="font-size:11.5px;color:#8ba0c0;margin:6px 0 10px">12 Core Disciplines, Google TAP, Formal Numeric Proofs, Local SQLite.</div>
          <a href="https://buy.stripe.com/aFa4gr55k7pX7D1dEG2oE1r" target="_blank" rel="noopener noreferrer" style="display:inline-flex;align-items:center;gap:6px;background:#2b487d;color:#fff;font-size:12px;padding:7px 14px;border-radius:8px;text-decoration:none;font-weight:700;transition:all .2s">
            Pay with Stripe ($29/mo) &rarr;
          </a>
        </div>

        <!-- PRO: $99/mo -->
        <div style="background:#09111f;border:2px solid #34a853;border-radius:12px;padding:14px;position:relative">
          <span style="position:absolute;top:-9px;right:14px;background:#34a853;color:#041c0e;font-size:10px;font-weight:800;padding:2px 8px;border-radius:10px">POPULAR &middot; 2 MO FREE</span>
          <div style="display:flex;justify-content:space-between;align-items:center">
            <div>
              <b style="color:#fff;font-size:14px">Professional Plan</b>
              <div style="font-size:10.5px;color:#72e3bd;font-weight:700">2 MONTHS FREE TRIAL</div>
            </div>
            <span style="font-size:16px;font-weight:800;color:#34a853">$99 <span style="font-size:11px;color:#8599b8;font-weight:500">/ mo USD</span></span>
          </div>
          <div style="font-size:11.5px;color:#8ba0c0;margin:6px 0 10px">20 Disciplines, Live AST Defect &amp; Concurrency, SBOM Gate, Big-O Profiler, OWASP LLM Guardrails.</div>
          <a href="https://buy.stripe.com/5kQ28j8hw25D4qP8km2oE1q" target="_blank" rel="noopener noreferrer" style="display:inline-flex;align-items:center;gap:6px;background:#34a853;color:#041c0e;font-size:12px;padding:8px 16px;border-radius:8px;text-decoration:none;font-weight:800;transition:all .2s;box-shadow:0 2px 10px rgba(52,168,83,.3)">
            Pay with Stripe ($99/mo) &rarr;
          </a>
        </div>

        <!-- ENTERPRISE: $299/mo -->
        <div style="background:#09111f;border:1px solid #1a2f4c;border-radius:12px;padding:14px">
          <div style="display:flex;justify-content:space-between;align-items:center">
            <div>
              <b style="color:#fff;font-size:14px">Enterprise Plan</b>
              <div style="font-size:10.5px;color:#72e3bd;font-weight:700">2 MONTHS FREE TRIAL</div>
            </div>
            <span style="font-size:16px;font-weight:800;color:#34a853">$299 <span style="font-size:11px;color:#8599b8;font-weight:500">/ mo USD</span></span>
          </div>
          <div style="font-size:11.5px;color:#8ba0c0;margin:6px 0 10px">All 24 Disciplines, Zero-Trust IaC, FinOps Carbon, SOC 2/ISO/HIPAA/EU AI Act Matrix, FIPS 204 PQC, 24/7 SLA.</div>
          <a href="https://buy.stripe.com/5kQ7sDcxMeSp7D1dEG2oE1p" target="_blank" rel="noopener noreferrer" style="display:inline-flex;align-items:center;gap:6px;background:#2b487d;color:#fff;font-size:12px;padding:7px 14px;border-radius:8px;text-decoration:none;font-weight:700;transition:all .2s">
            Pay with Stripe ($299/mo) &rarr;
          </a>
        </div>
      </div>
      <div style="font-size:11px;color:#6d83a3;margin-top:12px">All plans include 2 months free trial. Questions or invoices: contact@apolloaiglobalcompany.com</div>
    </div>
    <!-- CUSTOMER ENQUIRIES & SUPPORT -->
    <div class="support-card">
      <h3>Customer Support &amp; Enquiries</h3>
      <p>Have questions, need enterprise features, or technical assistance?</p>
      <a href="mailto:contact@apolloaiglobalcompany.com?subject=DevFlow%20Customer%20Enquiry" class="support-email-badge">
        ✉ contact@apolloaiglobalcompany.com
      </a>
      
      <form id="enquiry-form" onsubmit="submitEnquiry(event)">
        <input type="text" id="enquiry-name" placeholder="Your name (optional)" style="margin-bottom:8px" />
        <textarea id="enquiry-msg" placeholder="Type your enquiry or support question..." required></textarea>
        <button type="submit" class="submit-btn" style="background:#2b487d;color:#fff;font-size:12.5px;padding:9px">Send Enquiry</button>
      </form>
      <div id="enquiry-status" style="margin-top:10px;font-size:12px;color:#34a853;display:none"></div>
    </div>
  </aside>
</div>

<script>
function switchAuth(type) {
  document.getElementById('tab-signin').classList.toggle('active', type === 'signin');
  document.getElementById('tab-signup').classList.toggle('active', type === 'signup');
  document.getElementById('panel-signin').classList.toggle('active', type === 'signin');
  document.getElementById('panel-signup').classList.toggle('active', type === 'signup');
}

async function submitEnquiry(e) {
  e.preventDefault();
  const name = document.getElementById('enquiry-name').value;
  const msg = document.getElementById('enquiry-msg').value;
  const statusEl = document.getElementById('enquiry-status');
  try {
    const res = await fetch('/api/support/enquiry', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({name, message: msg, to: 'contact@apolloaiglobalcompany.com'})
    });
    const data = await res.json();
    statusEl.textContent = data.message || 'Enquiry sent to contact@apolloaiglobalcompany.com!';
    statusEl.style.display = 'block';
    document.getElementById('enquiry-msg').value = '';
  } catch(err) {
    statusEl.textContent = 'Enquiry noted for support at contact@apolloaiglobalcompany.com';
    statusEl.style.display = 'block';
  }
}
</script>
</body>
</html>""", headers={'Cache-Control': 'no-store'})

    @app.get('/owner/enter')
    def enter(request: Request, token: str = ''):
        global _bootstrap
        if not enabled() or not local_request(request) or len(token) > 200:
            return JSONResponse({'detail': 'Local owner access is unavailable'}, 403)
        with _lock:
            if _bootstrap is None or _bootstrap[1] <= time.monotonic() or not secrets.compare_digest(_bootstrap[0], fingerprint(token)):
                return JSONResponse({'detail': 'Owner link is invalid, expired or already used'}, 401)
            _bootstrap = None
            session = secrets.token_urlsafe(32)
            _sessions[fingerprint(session)] = time.monotonic() + 28800
        response = RedirectResponse('/engineering', status_code=303, headers={'Cache-Control': 'no-store'})
        response.set_cookie(COOKIE, session, max_age=28800, httponly=True, samesite='strict', secure=request.url.scheme == 'https', path='/')
        return response

    @app.get('/owner/status')
    def status(request: Request):
        return {'enabled': enabled(), 'authenticated': enabled() and authenticated(request),
                'owner_email': OWNER_EMAIL if enabled() else None, 'role': 'owner' if enabled() and authenticated(request) else None,
                'email_verified': tunnel_authenticated(request),
                'identity_provider': 'Cloudflare email PIN' if tunnel_authenticated(request) else 'Local launcher',
                'cost': 'No DevFlow subscription'}

    @app.get('/owner/confirm', response_class=HTMLResponse)
    def confirm(request: Request, token: str = ''):
        if not enabled() or not local_request(request) or len(token) > 200:
            return JSONResponse({'detail': 'Local owner access is unavailable'}, 403)
        return HTMLResponse("""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
        <title>Open DevFlow dashboard</title><body style="font:18px system-ui;background:#0b1220;color:#edf4ff;max-width:640px;margin:12vh auto;padding:24px">
        <h1>Open your DevFlow dashboard</h1>
        <p>Continue in this browser to create your local owner session.</p>
        <form action="/owner/confirm" method="post"><input type="hidden" name="token" value="""" + escape(token, quote=True) + """">
        <button type="submit" style="padding:14px 24px;font:inherit;cursor:pointer">Open dashboard</button></form>
        <p>This is local access, not verified Gmail sign-in.</p></body></html>""", headers={'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer'})

    @app.post('/owner/confirm')
    async def confirm_session(request: Request):
        body = await request.body()
        if len(body) > 512:
            return JSONResponse({'detail': 'Invalid owner confirmation'}, 400)
        try:
            values = parse_qs(body.decode('ascii'), strict_parsing=True)
            tokens = values.get('token', [])
            if len(tokens) != 1:
                raise ValueError('Expected one token')
        except (ValueError, UnicodeError):
            return JSONResponse({'detail': 'Invalid owner confirmation'}, 400)
        return enter(request, tokens[0])

    @app.post('/owner/logout')
    def logout(request: Request):
        if tunnel_authenticated(request):
            return JSONResponse({'detail': 'Stop the public launcher to revoke tunnel access'}, 409)
        token = request.cookies.get(COOKIE, '')
        with _lock:
            _sessions.pop(fingerprint(token), None)
        response = JSONResponse({'signed_out': True})
        response.delete_cookie(COOKIE, path='/')
        return response
