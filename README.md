# SOC Monitoring Dashboard

Flask-based SOC monitoring dashboard with:
- Login (`Flask-Login`)
- Security logs + alert detection
- Realtime updates (Server-Sent Events)
- CSV export

## Requirements
- Python 3.10+ (recommended)

## Setup (Windows PowerShell)

```bash
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Create env file:

```bash
copy .env.example .env
```

Run:

```bash
python app.py
```

Open:
- `http://127.0.0.1:5000/login`

## Environment variables
- `SECRET_KEY`: required (set a strong random value)
- `ADMIN_USERNAME`, `ADMIN_PASSWORD`: initial admin user created on first run
- `DATABASE_URL`: default `sqlite:///instance/database.db`
- `FLASK_DEBUG`: `1` for dev
- `HOST`, `PORT`

## Project structure
- `app.py`: main app (routes, models)
- `templates/`: HTML templates
- `static/`: CSS/JS assets
- `detector/`: alert rules/engine
- `simulator/`: log generator
