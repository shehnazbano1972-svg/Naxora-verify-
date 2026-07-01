import os
import secrets
import sqlite3
import hashlib
import hmac
from datetime import datetime
from functools import wraps

import requests
from flask import (
    Flask, redirect, request, session,
    jsonify, render_template_string, url_for
)

app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY", secrets.token_hex(32))

DISCORD_CLIENT_ID = os.getenv("DISCORD_CLIENT_ID")
DISCORD_CLIENT_SECRET = os.getenv("DISCORD_CLIENT_SECRET")
DISCORD_REDIRECT_URI = os.getenv("DISCORD_REDIRECT_URI")
BOT_API_URL = os.getenv("BOT_API_URL", "")
VERIFY_SECRET = os.getenv("VERIFY_SECRET", "changeme")

DB_PATH = os.getenv("DB_PATH", "verified_users.db")

DISCORD_API = "https://discord.com/api/v10"
OAUTH_URL = "https://discord.com/oauth2/authorize"
TOKEN_URL = "https://discord.com/api/oauth2/token"


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS verified_users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            discord_id TEXT UNIQUE NOT NULL,
            username TEXT NOT NULL,
            discriminator TEXT DEFAULT '0',
            avatar TEXT,
            access_token TEXT NOT NULL,
            refresh_token TEXT,
            verified_at TEXT NOT NULL,
            guild_id TEXT,
            ip_address TEXT
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS verify_configs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            guild_id TEXT UNIQUE NOT NULL,
            verify_channel_id TEXT,
            verified_role_id TEXT,
            log_channel_id TEXT,
            setup_by TEXT,
            created_at TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()


def require_secret(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        auth = request.headers.get("Authorization", "")
        expected = f"Bearer {VERIFY_SECRET}"
        if not hmac.compare_digest(auth, expected):
            return jsonify({"error": "Unauthorized"}), 401
        return f(*args, **kwargs)
    return decorated


HTML_BASE = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{% block title %}Naxora Verify{% endblock %}</title>
<style>
  :root {
    --bg: #0d0d0d;
    --surface: #161616;
    --surface2: #1e1e1e;
    --border: #2a2a2a;
    --accent: #5865F2;
    --accent-hover: #4752c4;
    --green: #57f287;
    --red: #ed4245;
    --yellow: #fee75c;
    --text: #e0e0e0;
    --muted: #888;
  }
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body {
    background: var(--bg);
    color: var(--text);
    font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 20px;
  }
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 16px;
    padding: 40px;
    max-width: 440px;
    width: 100%;
    text-align: center;
    box-shadow: 0 8px 32px rgba(0,0,0,0.4);
  }
  .logo { font-size: 48px; margin-bottom: 12px; }
  h1 { font-size: 24px; font-weight: 700; margin-bottom: 8px; color: #fff; }
  p { color: var(--muted); font-size: 15px; margin-bottom: 24px; line-height: 1.6; }
  .btn {
    display: inline-flex;
    align-items: center;
    gap: 10px;
    background: var(--accent);
    color: #fff;
    border: none;
    border-radius: 8px;
    padding: 13px 28px;
    font-size: 16px;
    font-weight: 600;
    cursor: pointer;
    text-decoration: none;
    transition: background 0.2s, transform 0.1s;
  }
  .btn:hover { background: var(--accent-hover); transform: translateY(-1px); }
  .btn:active { transform: translateY(0); }
  .badge {
    display: inline-block;
    padding: 5px 14px;
    border-radius: 20px;
    font-size: 13px;
    font-weight: 600;
    margin-bottom: 20px;
  }
  .badge-green { background: rgba(87,242,135,0.15); color: var(--green); border: 1px solid rgba(87,242,135,0.3); }
  .badge-red { background: rgba(237,66,69,0.15); color: var(--red); border: 1px solid rgba(237,66,69,0.3); }
  .avatar {
    width: 80px; height: 80px;
    border-radius: 50%;
    border: 3px solid var(--accent);
    margin: 0 auto 16px;
    display: block;
  }
  .info-row {
    background: var(--surface2);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 12px 16px;
    margin-bottom: 10px;
    text-align: left;
    font-size: 14px;
  }
  .info-row span { color: var(--muted); font-size: 12px; display: block; margin-bottom: 2px; }
  .steps {
    text-align: left;
    margin-bottom: 24px;
  }
  .step {
    display: flex;
    gap: 12px;
    align-items: flex-start;
    margin-bottom: 14px;
    font-size: 14px;
    color: var(--muted);
  }
  .step-num {
    background: var(--accent);
    color: #fff;
    width: 22px; height: 22px;
    border-radius: 50%;
    font-size: 12px;
    font-weight: 700;
    display: flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }
  .discord-icon { width: 22px; height: 22px; }
</style>
</head>
<body>
{% block body %}{% endblock %}
</body>
</html>
"""

INDEX_HTML = HTML_BASE.replace("{% block body %}{% endblock %}", """
<div class="card">
  <div class="logo">🛡️</div>
  <h1>Naxora Verification</h1>
  <p>Verify your Discord account to gain access to the server. Click the button below to authenticate with Discord.</p>
  <div class="steps">
    <div class="step"><div class="step-num">1</div><div>Click "Verify with Discord" below</div></div>
    <div class="step"><div class="step-num">2</div><div>Authorize the application on Discord</div></div>
    <div class="step"><div class="step-num">3</div><div>You'll be redirected back and verified automatically</div></div>
  </div>
  <a href="/auth/discord" class="btn">
    <svg class="discord-icon" viewBox="0 0 24 24" fill="white" xmlns="http://www.w3.org/2000/svg">
      <path d="M20.317 4.37a19.791 19.791 0 0 0-4.885-1.515.074.074 0 0 0-.079.037c-.21.375-.444.864-.608 1.25a18.27 18.27 0 0 0-5.487 0 12.64 12.64 0 0 0-.617-1.25.077.077 0 0 0-.079-.037A19.736 19.736 0 0 0 3.677 4.37a.07.07 0 0 0-.032.027C.533 9.046-.32 13.58.099 18.057a.082.082 0 0 0 .031.057 19.9 19.9 0 0 0 5.993 3.03.078.078 0 0 0 .084-.028 14.09 14.09 0 0 0 1.226-1.994.076.076 0 0 0-.041-.106 13.107 13.107 0 0 1-1.872-.892.077.077 0 0 1-.008-.128 10.2 10.2 0 0 0 .372-.292.074.074 0 0 1 .077-.01c3.928 1.793 8.18 1.793 12.062 0a.074.074 0 0 1 .078.01c.12.098.246.198.373.292a.077.077 0 0 1-.006.127 12.299 12.299 0 0 1-1.873.892.077.077 0 0 0-.041.107c.36.698.772 1.362 1.225 1.993a.076.076 0 0 0 .084.028 19.839 19.839 0 0 0 6.002-3.03.077.077 0 0 0 .032-.054c.5-5.177-.838-9.674-3.549-13.66a.061.061 0 0 0-.031-.03z"/>
    </svg>
    Verify with Discord
  </a>
</div>
""")

SUCCESS_HTML = HTML_BASE.replace("{% block body %}{% endblock %}", """
<div class="card">
  {% if avatar_url %}
  <img src="{{ avatar_url }}" class="avatar" alt="Avatar">
  {% else %}
  <div class="logo">✅</div>
  {% endif %}
  <span class="badge badge-green">✓ Verified</span>
  <h1>You're Verified!</h1>
  <p>Welcome, <strong>{{ username }}</strong>! Your account has been successfully verified.</p>
  <div class="info-row">
    <span>Discord ID</span>
    {{ discord_id }}
  </div>
  <div class="info-row">
    <span>Verified At</span>
    {{ verified_at }}
  </div>
  <p style="margin-top:20px;font-size:13px;">You can now close this tab and return to Discord.</p>
</div>
""")

ERROR_HTML = HTML_BASE.replace("{% block body %}{% endblock %}", """
<div class="card">
  <div class="logo">❌</div>
  <span class="badge badge-red">Error</span>
  <h1>Verification Failed</h1>
  <p>{{ message }}</p>
  <a href="/" class="btn" style="margin-top:8px;">Try Again</a>
</div>
""")

ALREADY_HTML = HTML_BASE.replace("{% block body %}{% endblock %}", """
<div class="card">
  {% if avatar_url %}
  <img src="{{ avatar_url }}" class="avatar" alt="Avatar">
  {% else %}
  <div class="logo">🛡️</div>
  {% endif %}
  <span class="badge badge-green">✓ Already Verified</span>
  <h1>Already Verified</h1>
  <p>Hey <strong>{{ username }}</strong>, your account is already in our system.</p>
  <div class="info-row">
    <span>First Verified</span>
    {{ verified_at }}
  </div>
  <p style="margin-top:20px;font-size:13px;">You can close this tab and return to Discord.</p>
</div>
""")


@app.route("/")
def index():
    return render_template_string(INDEX_HTML)


@app.route("/auth/discord")
def auth_discord():
    state = secrets.token_urlsafe(16)
    session["oauth_state"] = state
    guild_id = request.args.get("guild_id", "")
    session["guild_id"] = guild_id

    params = {
        "client_id": DISCORD_CLIENT_ID,
        "redirect_uri": DISCORD_REDIRECT_URI,
        "response_type": "code",
        "scope": "identify guilds.join",
        "state": state,
        "prompt": "none",
    }
    url = OAUTH_URL + "?" + "&".join(f"{k}={v}" for k, v in params.items())
    return redirect(url)


@app.route("/callback")
def callback():
    error = request.args.get("error")
    if error:
        return render_template_string(ERROR_HTML, message="Discord authorization was denied.")

    code = request.args.get("code")
    state = request.args.get("state")

    if not code:
        return render_template_string(ERROR_HTML, message="No authorization code received.")

    if state != session.get("oauth_state"):
        return render_template_string(ERROR_HTML, message="Invalid state parameter. Please try again.")

    token_data = {
        "client_id": DISCORD_CLIENT_ID,
        "client_secret": DISCORD_CLIENT_SECRET,
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": DISCORD_REDIRECT_URI,
    }

    try:
        token_resp = requests.post(TOKEN_URL, data=token_data, timeout=10)
        token_resp.raise_for_status()
        tokens = token_resp.json()
    except Exception as e:
        return render_template_string(ERROR_HTML, message=f"Failed to get access token: {str(e)}")

    access_token = tokens.get("access_token")
    refresh_token = tokens.get("refresh_token")

    if not access_token:
        return render_template_string(ERROR_HTML, message="No access token in response.")

    try:
        user_resp = requests.get(
            f"{DISCORD_API}/users/@me",
            headers={"Authorization": f"Bearer {access_token}"},
            timeout=10
        )
        user_resp.raise_for_status()
        user = user_resp.json()
    except Exception as e:
        return render_template_string(ERROR_HTML, message=f"Failed to fetch user info: {str(e)}")

    discord_id = user["id"]
    username = user.get("global_name") or user.get("username", "Unknown")
    discriminator = user.get("discriminator", "0")
    avatar_hash = user.get("avatar")
    avatar_url = None
    if avatar_hash:
        avatar_url = f"https://cdn.discordapp.com/avatars/{discord_id}/{avatar_hash}.png?size=128"
    else:
        default_idx = (int(discord_id) >> 22) % 6
        avatar_url = f"https://cdn.discordapp.com/embed/avatars/{default_idx}.png"

    guild_id = session.pop("guild_id", None) or request.args.get("guild_id")
    ip_address = request.headers.get("X-Forwarded-For", request.remote_addr)
    if ip_address and "," in ip_address:
        ip_address = ip_address.split(",")[0].strip()

    conn = get_db()
    existing = conn.execute(
        "SELECT * FROM verified_users WHERE discord_id = ?", (discord_id,)
    ).fetchone()

    if existing:
        conn.execute(
            "UPDATE verified_users SET access_token=?, refresh_token=?, username=?, avatar=? WHERE discord_id=?",
            (access_token, refresh_token, username, avatar_hash, discord_id)
        )
        conn.commit()
        conn.close()
        return render_template_string(ALREADY_HTML,
            username=username,
            avatar_url=avatar_url,
            verified_at=existing["verified_at"]
        )

    verified_at = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
    conn.execute("""
        INSERT INTO verified_users
        (discord_id, username, discriminator, avatar, access_token, refresh_token, verified_at, guild_id, ip_address)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (discord_id, username, discriminator, avatar_hash, access_token, refresh_token, verified_at, guild_id, ip_address))
    conn.commit()
    conn.close()

    return render_template_string(SUCCESS_HTML,
        username=username,
        discord_id=discord_id,
        avatar_url=avatar_url,
        verified_at=verified_at
    )


@app.route("/api/verified-users")
@require_secret
def api_verified_users():
    guild_id = request.args.get("guild_id")
    limit = request.args.get("limit", type=int)
    offset = request.args.get("offset", 0, type=int)

    conn = get_db()
    if guild_id:
        query = "SELECT * FROM verified_users WHERE guild_id = ? ORDER BY verified_at DESC"
        rows = conn.execute(query, (guild_id,)).fetchall()
    else:
        query = "SELECT * FROM verified_users ORDER BY verified_at DESC"
        rows = conn.execute(query).fetchall()

    total = len(rows)

    if limit:
        rows = rows[offset:offset + limit]

    users = []
    for row in rows:
        users.append({
            "discord_id": row["discord_id"],
            "username": row["username"],
            "discriminator": row["discriminator"],
            "avatar": row["avatar"],
            "access_token": row["access_token"],
            "refresh_token": row["refresh_token"],
            "verified_at": row["verified_at"],
            "guild_id": row["guild_id"],
        })

    conn.close()
    return jsonify({"total": total, "count": len(users), "users": users})


@app.route("/api/verified-users/count")
@require_secret
def api_user_count():
    guild_id = request.args.get("guild_id")
    conn = get_db()
    if guild_id:
        row = conn.execute(
            "SELECT COUNT(*) as c FROM verified_users WHERE guild_id = ?", (guild_id,)
        ).fetchone()
    else:
        row = conn.execute("SELECT COUNT(*) as c FROM verified_users").fetchone()
    conn.close()
    return jsonify({"count": row["c"]})


@app.route("/api/verified-users/<discord_id>")
@require_secret
def api_get_user(discord_id):
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM verified_users WHERE discord_id = ?", (discord_id,)
    ).fetchone()
    conn.close()
    if not row:
        return jsonify({"error": "User not found"}), 404
    return jsonify({
        "discord_id": row["discord_id"],
        "username": row["username"],
        "discriminator": row["discriminator"],
        "avatar": row["avatar"],
        "access_token": row["access_token"],
        "refresh_token": row["refresh_token"],
        "verified_at": row["verified_at"],
        "guild_id": row["guild_id"],
    })


@app.route("/api/verified-users/<discord_id>", methods=["DELETE"])
@require_secret
def api_delete_user(discord_id):
    conn = get_db()
    conn.execute("DELETE FROM verified_users WHERE discord_id = ?", (discord_id,))
    conn.commit()
    conn.close()
    return jsonify({"success": True, "message": f"User {discord_id} removed"})


@app.route("/api/verify-config", methods=["POST"])
@require_secret
def api_set_verify_config():
    data = request.get_json()
    if not data or not data.get("guild_id"):
        return jsonify({"error": "guild_id required"}), 400

    guild_id = data["guild_id"]
    verify_channel_id = data.get("verify_channel_id")
    verified_role_id = data.get("verified_role_id")
    log_channel_id = data.get("log_channel_id")
    setup_by = data.get("setup_by")
    created_at = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")

    conn = get_db()
    conn.execute("""
        INSERT INTO verify_configs (guild_id, verify_channel_id, verified_role_id, log_channel_id, setup_by, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(guild_id) DO UPDATE SET
          verify_channel_id=excluded.verify_channel_id,
          verified_role_id=excluded.verified_role_id,
          log_channel_id=excluded.log_channel_id,
          setup_by=excluded.setup_by,
          created_at=excluded.created_at
    """, (guild_id, verify_channel_id, verified_role_id, log_channel_id, setup_by, created_at))
    conn.commit()
    conn.close()
    return jsonify({"success": True})


@app.route("/api/verify-config/<guild_id>")
@require_secret
def api_get_verify_config(guild_id):
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM verify_configs WHERE guild_id = ?", (guild_id,)
    ).fetchone()
    conn.close()
    if not row:
        return jsonify({"error": "No config found"}), 404
    return jsonify({
        "guild_id": row["guild_id"],
        "verify_channel_id": row["verify_channel_id"],
        "verified_role_id": row["verified_role_id"],
        "log_channel_id": row["log_channel_id"],
        "setup_by": row["setup_by"],
        "created_at": row["created_at"],
    })


@app.route("/health")
def health():
    return jsonify({"status": "ok", "service": "naxora-verify"})


if __name__ == "__main__":
    init_db()
    port = int(os.getenv("PORT", 5000))
    debug = os.getenv("FLASK_DEBUG", "false").lower() == "true"
    app.run(host="0.0.0.0", port=port, debug=debug)
