# Norvex

[Try the hosted demo](https://sivamdangua.pages.dev/norvex/)

I started Norvex with a question I had while looking at network flows. If an IP shows up again a month later, how quickly can I find the older case, see what connected the two events and check what the analyst decided?

I keep the raw evidence, searchable descriptions and analyst verdicts separate. That lets me revisit a decision without changing the original event. I also strip known dataset labels from the text used for retrieval. A label like BENIGN would give away part of the answer.

## How I search a case

FastAPI saves events in PostgreSQL and links the observables in Neo4j. Consolidation uses the pretrained [MiniLM model](https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2) to turn descriptions into 384 numbers each. I store those vectors in pgvector and compare them by cosine distance.

I check exact indicators first. If they fill the result list, I skip the model. Otherwise I use similar descriptions to fill the remaining places. The graph helps me trace shared entities back to the evidence. A strong match still needs someone to review it. I haven't trained a threat classifier or measured detection accuracy.

## Run locally

I use Python 3.11 or newer and Docker Compose. Start in the project folder with a fresh Python virtual environment activated. Use a separate copy for testing and keep the ports free.

```sh
python setup_env.py
python -m pip install -r backend/requirements.txt
python -m unittest discover -s tests -v
docker compose up -d --wait
python scripts/check_databases.py
python -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000 and sign in with the local credentials in .env. Setup creates this file once. Keep it private. Refreshing clears the dashboard session. Use Sign out to revoke your session. Sessions expire after 45 minutes and are cleared by restarting the single local server process. Run one worker.

## Try a small example

Save these two rows as a UTF-8 CSV and open Dataset Manager. The addresses are reserved for documentation. Upload the file, run consolidation and search for 192.0.2.10. Both rows share that source. The first embedding run may download the model.

```csv
timestamp,source_ip,destination_ip,destination_port,protocol
2026-07-01T09:00:00,192.0.2.10,198.51.100.5,443,TCP
2026-07-02T11:30:00,192.0.2.10,198.51.100.8,443,TCP
```

The CSV endpoint accepts up to 8 MiB and 5,000 rows. Each normalized event must fit in 64 KiB. It treats uploaded rows as ordinary observations, including this example. Use the JSON endpoint with the synthetic flag set to true if you need synthetic records counted separately.

For a larger experiment I use [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html). Place the original TrafficLabelling files under dataset/GeneratedLabelledFlows/TrafficLabelling and run `python scripts/import_cicids2017.py --dry-run --max-rows 10`. The limit applies per file. The importer skips BENIGN rows, so I wouldn't use its results to estimate real traffic prevalence.

## Scope

I built this for one local analyst. The login limit is shared across the process. The tests substitute database calls and the database check only verifies connectivity and schema access. Writes to the two databases can get out of sync if one fails. Keep this on loopback and use example data for demos.

## Testing with disposable databases

I run `python scripts/test_integration.py` from the project root after caching MiniLM locally. It uses separate Docker volumes, random loopback ports and two synthetic events. It checks duplicate handling, a graph lookup, feedback and vector search, then removes its own containers and volumes. Use `--config-only` to validate the temporary Compose configuration without starting any containers.

The local FastAPI server serves the dashboard in frontend/dist. It uses a same-origin API, a session token held in memory and raw UTF-8 CSV uploads. No Node packages are needed. The separate public demo contains only example data. Its mock responses are fixed. I keep the local application and private logs off the public site.
