"""Run from the Norvex project root with the backend dependencies installed."""
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from time import perf_counter

ROOT = Path(__file__).resolve().parents[1]

def check(condition, name):
    if not condition:
        raise RuntimeError(name)
    print("PASS", name, flush=True)


def exercise(pg, bolt, db_password, graph_password):
    os.environ.update(
        DATABASE_URL=f"postgresql+psycopg://norvex:{db_password}@127.0.0.1:{pg}/norvex",
        NEO4J_URI=f"bolt://127.0.0.1:{bolt}", NEO4J_USER="neo4j",
        NEO4J_PASSWORD=graph_password,
        ADMIN_USERNAME="test_analyst", ADMIN_PASSWORD=secrets.token_hex(24),
        EMBEDDING_MODEL="sentence-transformers/all-MiniLM-L6-v2",
        HF_HUB_OFFLINE="1",
    )
    sys.path.insert(0, str(ROOT / "backend"))
    from fastapi.testclient import TestClient
    from app.main import app
    from app.db import engine

    with TestClient(app, base_url="http://127.0.0.1", raise_server_exceptions=False) as client:
        def call(method, path, **kwargs):
            start = perf_counter()
            response = client.request(method, "/api/" + path, **kwargs)
            print(method, path, response.status_code, round(1000*(perf_counter()-start)), "ms", flush=True)
            if response.status_code != 200:
                raise RuntimeError(f"Failed at {path} with HTTP {response.status_code}")
            return response.json()

        check(call("GET","health")["ready"], "PostgreSQL and Neo4j connectivity")
        check(client.get("/api/stats").status_code == 401, "Anonymous access rejected")
        token = call("POST","auth/login",json={"username":"test_analyst","password":os.environ["ADMIN_PASSWORD"]})
        client.headers.update({"Authorization":"Bearer " + token["access_token"]})
        check(call("GET","stats")["audit_events"] == 0, "Empty test database")
        events = [{"source_ip":"192.0.2.10","destination_ip":f"198.51.100.{i}",
                   "title":title,"synthetic":True,"protocol":"TCP","destination_port":443}
                  for i,title in enumerate(["Unsuccessful employee login","Daily inventory update"],1)]
        check(call("POST","ingest/json",json={"events":events})["ingested"] == 2, "Event ingestion")
        check(call("POST","ingest/json",json={"events":events})["duplicates_skipped"] == 2, "Duplicate detection")
        stats = call("GET","stats")
        check(all(stats[k] == 2 for k in ("synthetic_events","cases","memories","evidence")), "Evidence counts")
        query = {"query":"192.0.2.10","max_hops":1,"top_k":2}
        result = call("POST","investigate",json=query)
        check(len(result["historical_cases"]) == 2 and result["graph"]["edges"], "Exact search and graph traversal")
        case = result["historical_cases"][0]["case_uuid"]
        call("POST",f"cases/{case}/verdict",json={"verdict":"inconclusive","reason":"Synthetic integration test"})
        check(call("GET","stats")["analyst_verdicts"] == 1, "Analyst feedback stored")
        check(call("POST","memory/consolidate")["processed"] == 2, "MiniLM embeddings stored")
        check(call("POST","memory/consolidate")["processed"] == 0, "No repeated work")
        rows = call("GET","memory/search",params={"q":"Authentication failed","limit":2})["results"]
        check(any(r["match_type"] == "semantic" for r in rows), "Vector retrieval")
        sample = "timestamp,source_ip,destination_ip,protocol\n2026-01-05T08:00:00,192.0.2.9,198.51.100.2,TCP"
        uploaded = call("POST","ingest/csv",headers={"Content-Type":"text/csv"},content=sample)
        check(uploaded["ingested"] == 1, "CSV accepted with dashboard content type")
        check(call("GET","cases")["total"] == 3, "Case listing")
        check(len(call("GET","audit")["items"]) == 3, "Audit entries")
    engine.dispose()


def run():
    project = "norvextest" + secrets.token_hex(8)
    db_password, graph_password = secrets.token_hex(20), secrets.token_hex(20)
    env = dict(os.environ, POSTGRES_PASSWORD=db_password, NEO4J_PASSWORD=graph_password)
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        (work / "backend").mkdir()
        shutil.copyfile(ROOT / "backend/init.sql",work / "backend/init.sql")
        config = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        for port in (5432, 7474, 7687):
            config = config.replace(f"127.0.0.1:{port}:{port}",f"127.0.0.1::{port}")
        (work / "compose.yaml").write_text(config,encoding="utf-8")

        def compose(*args, capture=False):
            return subprocess.run(["docker","compose","-p",project,"-f","compose.yaml",*args],
                                  env=env,cwd=work,check=True,text=True,
                                  stdout=subprocess.PIPE if capture else None).stdout

        compose("config","--quiet")
        print("PASS Isolated Compose configuration",flush=True)
        if "--config-only" in sys.argv:
            return
        subprocess.run(["docker","version","--format","{{.Server.Version}}"],check=True)
        try:
            compose("up","-d","--wait","--wait-timeout","180")
            def port(service, internal):
                address = compose("port",service,str(internal),capture=True).strip()
                if not address.startswith("127.0.0.1:"):
                    raise RuntimeError("Unexpected test binding")
                return int(address.split(":")[-1])
            exercise(port("postgres",5432),port("neo4j",7687),db_password,graph_password)
        finally:
            compose("down","--volumes")
        print("All checks passed and temporary test services removed.")


if __name__ == "__main__":
    run()
