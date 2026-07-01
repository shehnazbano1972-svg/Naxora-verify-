# Naxora Verify Website

A platform-independent Discord OAuth2 verification website. Runs on Railway, Render, VPS, Docker, or localhost — no code changes needed, only `.env` changes.

## Quick Start

```bash
pip install -r requirements.txt
cp .env.example .env
# Edit .env with your values
python app.py
```

## Environment Variables

| Variable | Required | Description |
|---|---|---|
| `FLASK_SECRET_KEY` | ✅ | Random secret for Flask sessions |
| `DISCORD_CLIENT_ID` | ✅ | Your Discord application's client ID |
| `DISCORD_CLIENT_SECRET` | ✅ | Your Discord application's client secret |
| `DISCORD_REDIRECT_URI` | ✅ | Exact callback URL registered in Discord |
| `VERIFY_SECRET` | ✅ | Shared secret with your Discord bot |
| `BOT_API_URL` | ❌ | Your bot's API URL (optional) |
| `FLASK_DEBUG` | ❌ | Set `true` for local dev only |
| `PORT` | ❌ | Port to bind (default: 5000) |
| `DB_PATH` | ❌ | SQLite DB path (default: verified_users.db) |

## Discord App Setup

1. Go to https://discord.com/developers/applications
2. Create or select your application
3. Go to **OAuth2 → General**
4. Add your callback URL to **Redirects**:
   - Local: `http://localhost:5000/callback`
   - Railway: `https://your-app.railway.app/callback`
5. Set `DISCORD_REDIRECT_URI` to match exactly

## API Endpoints (for your bot)

All endpoints require `Authorization: Bearer <VERIFY_SECRET>` header.

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/verified-users` | List all verified users |
| `GET` | `/api/verified-users?guild_id=123` | Filter by guild |
| `GET` | `/api/verified-users?limit=10&offset=0` | Paginate results |
| `GET` | `/api/verified-users/count` | Get total count |
| `GET` | `/api/verified-users/<id>` | Get specific user |
| `DELETE` | `/api/verified-users/<id>` | Remove a user |
| `POST` | `/api/verify-config` | Save guild verify config |
| `GET` | `/api/verify-config/<guild_id>` | Get guild config |
| `GET` | `/health` | Health check |

## Deploy on Railway

1. Push code to GitHub
2. Connect repo on railway.app
3. Add all environment variables in Railway dashboard
4. Deploy — Railway auto-detects the `Dockerfile`

## Deploy on Render

1. Push code to GitHub
2. Create a new **Web Service** on render.com
3. Connect your repo
4. Set environment variables
5. Build: `pip install -r requirements.txt`
6. Start: `python app.py`

## Deploy with Docker

```bash
docker build -t naxora-verify .
docker run -p 5000:5000 --env-file .env naxora-verify
```
