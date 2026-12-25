# Norvex · SOC investigation memory

Look up a security event, compare its description with earlier cases and inspect shared observables. Analysts can record verdicts separately from the original evidence. Similarity is a lead that requires review.

## Architecture

- React and TypeScript provide the analyst interface.
- FastAPI validates requests and handles case search and authentication.
- PostgreSQL with pgvector stores evidence and vectors. MiniLM encodes descriptions during consolidation.
- Neo4j connects observations to entities for graph traversal.

## Local setup

Use Python 3.11 or 3.12, Node.js 22 and Docker Compose. From a fresh checkout run the following in separate stages.

1. Run `python setup_env.py` in the repository root once. This creates private credentials and refuses to overwrite an existing file.
2. Run `docker compose up -d` and check both services with `docker compose ps`.
3. Create a virtual environment with `python -m venv .venv`, activate it, then run `python -m pip install -r backend/requirements.txt`.
4. Run `python -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000`.
5. In a second terminal run `cd frontend`, `npm ci` and `npm run dev`. Open http://127.0.0.1:5173 and use the admin credentials in your local .env file.

Check http://127.0.0.1:8000/api/health and the interactive API docs at /docs. Run `python -m pytest tests` for the memory tests.

## Data and scope

Use synthetic events or your own authorized data. For CIC-IDS2017, obtain the [dataset from UNB](https://www.unb.ca/cic/datasets/ids-2017.html) separately and read `python scripts/import_cicids2017.py --help`. Start with --dry-run. The first embedding pass may need internet access to download the model.

This is a local academic prototype. Do not expose it to the internet or use real incident logs in public demos. The repository excludes database contents, original datasets and credentials.
