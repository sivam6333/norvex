import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from app.main import health
from app.db import engine
from sqlalchemy import text

if not health()["ready"]:
    sys.exit("Check Docker Compose and local database settings.")
with engine.connect() as connection:
    for table in ("audit_events", "cases", "memories", "analyst_verdicts"):
        connection.execute(text(f"SELECT 1 FROM {table} LIMIT 1"))
    connection.execute(text("SELECT '[1,2,3]'::vector"))
print("Both databases responded. The core tables and pgvector are available.")
