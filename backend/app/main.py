from secrets import compare_digest
from fastapi.middleware.trustedhost import TrustedHostMiddleware
import csv, io, json, uuid
from datetime import datetime, timezone
from fastapi import FastAPI, Depends, HTTPException, Request, Query
from starlette.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from .config import PROJECT_ROOT
from collections import deque
from time import monotonic
from pydantic import BaseModel, Field
from sqlalchemy import text
from neo4j import GraphDatabase
from .config import settings
from .db import get_db, ping_db
from .security import create_token, require_user, revoke_token
from .memory import sha256_json, extract_entities, embed, embed_many

app = FastAPI(title="Norvex API", version="1.0.0", docs_url=None, redoc_url=None, openapi_url=None)
login_attempts = deque()


@app.exception_handler(RequestValidationError)
async def invalid_request(request, exc):
    return JSONResponse({"detail": "Invalid request fields"}, status_code=422)


@app.middleware("http")
async def guard(request: Request, call_next):
    if request.method == "POST":
        if request.url.path == "/api/auth/login":
            now = monotonic()
            while login_attempts and now - login_attempts[0] >= 60:
                login_attempts.popleft()
            if len(login_attempts) >= 10:
                return JSONResponse({"detail": "Try again in a minute"}, 429)
            login_attempts.append(now)
        upload = request.url.path in {"/api/ingest/csv", "/api/ingest/json"}
        cap = 8 * 1024 * 1024 if upload else 32768
        size = request.headers.get("content-length", "")
        if not size.isascii() or not size.isdecimal() or len(size) > 10:
            return JSONResponse({"detail": "Content length required"}, 411)
        if int(size) > cap:
            return JSONResponse({"detail": "Request too large"}, 413)
        if int(size) and not request.url.path.endswith("/csv") and request.headers.get("content-type","").split(";")[0].lower() != "application/json":
            return JSONResponse({"detail": "Expected JSON"}, 415)
    return await call_next(request)


app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"])


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.update({
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "X-Frame-Options": "DENY",
        "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    })
    return response

_graph_schema_ready = False
GROUND_TRUTH_KEYS = {
    "label",
    "attack_category",
    "class",
    "target",
    "is_attack",
    "ground_truth",
}

def strip_ground_truth(value):
    if isinstance(value, dict):
        return {
            key: strip_ground_truth(item)
            for key, item in value.items()
            if str(key).strip().lower().replace(" ", "_") not in GROUND_TRUTH_KEYS
            and str(key).strip().lower() != "raw_record"
        }
    if isinstance(value, list):
        return [strip_ground_truth(item) for item in value]
    return value

def graph_driver():
    return GraphDatabase.driver(settings.neo4j_uri, auth=(settings.neo4j_user, settings.neo4j_password))

def ensure_graph_schema(driver):
    global _graph_schema_ready
    if _graph_schema_ready: return
    driver.execute_query("CREATE CONSTRAINT norvex_entity_uuid IF NOT EXISTS FOR (n:Entity) REQUIRE n.entity_uuid IS UNIQUE")
    driver.execute_query("CREATE CONSTRAINT norvex_event_uuid IF NOT EXISTS FOR (n:ObservedEvent) REQUIRE n.event_uuid IS UNIQUE")
    driver.execute_query("CREATE CONSTRAINT norvex_case_uuid IF NOT EXISTS FOR (n:Case) REQUIRE n.case_uuid IS UNIQUE")
    driver.execute_query("CREATE INDEX norvex_entity_lookup IF NOT EXISTS FOR (n:Entity) ON (n.entity_type, n.canonical_value)")
    _graph_schema_ready = True

class Login(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=512)
class InvestigateRequest(BaseModel):
    query: str = Field(min_length=3, max_length=5000)
    top_k: int = Field(default=8, ge=1, le=30)
    max_hops: int = Field(default=2, ge=0, le=3)
class VerdictRequest(BaseModel):
    verdict: str
    reason: str = Field(min_length=3, max_length=4000)

@app.get("/api/health")
def health():
    result = {"api": "ok", "postgres": "unknown", "neo4j": "unknown"}
    try: ping_db(); result["postgres"] = "ok"
    except Exception: result["postgres"] = "unavailable"
    try:
        with graph_driver() as d: d.verify_connectivity()
        result["neo4j"] = "ok"
    except Exception: result["neo4j"] = "unavailable"
    result["ready"] = result["postgres"] == "ok" and result["neo4j"] == "ok"
    return result

@app.post("/api/auth/login")
def login(body: Login):
    valid_user = compare_digest(body.username.encode(), settings.admin_username.encode())
    valid_password = compare_digest(body.password.encode(), settings.admin_password.encode())
    if not (valid_user and valid_password):
        raise HTTPException(status_code=401, detail="Invalid username or password")
    return {"access_token": create_token(body.username), "token_type": "bearer"}

app.post("/api/auth/logout")(revoke_token)

@app.get("/api/auth/me")
def me(user: str = Depends(require_user)):
    return {"username": user, "role": "admin"}

@app.get("/api/stats")
def stats(db=Depends(get_db), user: str = Depends(require_user)):
    tables = ["audit_events", "cases", "entities", "relationships", "evidence", "memories", "analyst_verdicts"]
    out = {}
    for table in tables:
        out[table] = db.execute(text(f"SELECT count(*) FROM {table}")).scalar_one()
    out["synthetic_events"] = db.execute(text("SELECT count(*) FROM audit_events WHERE synthetic=true")).scalar_one()
    out["real_events"] = out["audit_events"] - out["synthetic_events"]
    return out

@app.post("/api/ingest/json")
def ingest_json(payload: dict, db=Depends(get_db), user: str = Depends(require_user)):
    records = payload.get("events")
    if not isinstance(records, list) or not records:
        raise HTTPException(400, "Body must contain a non-empty 'events' array")
    if len(records) > 5000: raise HTTPException(413, "Maximum 5,000 events per batch")
    if any(not isinstance(r, dict) or not r or not isinstance(r.get("synthetic", False), bool)
           for r in records):
        raise HTTPException(400, "Invalid event or synthetic flag")
    for record in records:
        timestamp = record.get("timestamp") or record.get("event_time")
        if timestamp is not None:
            try:
                datetime.fromisoformat(timestamp)
            except (ValueError, TypeError):
                raise HTTPException(400, "Expected an ISO timestamp") from None
        if not isinstance(record.get("source_dataset", ""), str):
            raise HTTPException(400, "Invalid source name")
        try:
            encoded = json.dumps(record, allow_nan=False, ensure_ascii=False).encode()
        except (UnicodeError, ValueError, RecursionError):
            raise HTTPException(400, "Invalid event encoding") from None
        if b"\\u0000" in encoded or len(encoded) > 65536:
            raise HTTPException(400, "Event contains a null character or exceeds 64 KiB")
    count = 0
    duplicates = 0
    case_ids = set()
    graph_rows = []
    with graph_driver() as driver:
        ensure_graph_schema(driver)
        for record in records:
            record_hash = sha256_json(record)
            raw_event_id = record.get("event_id")
            try:
                event_uuid = uuid.UUID(str(raw_event_id)) if raw_event_id else uuid.uuid5(uuid.NAMESPACE_URL, record_hash)
            except ValueError:
                event_uuid = uuid.uuid5(uuid.NAMESPACE_URL, str(raw_event_id))
            event_time = record.get("timestamp") or record.get("event_time")
            source = record.get("source_dataset", "user_upload")
            synthetic = bool(record.get("synthetic", False))
            ground_truth = {
                k: v for k, v in record.items()
                if str(k).strip().lower().replace(" ", "_") in GROUND_TRUTH_KEYS
            }
            safe_context = strip_ground_truth(record)
            inserted = db.execute(text("""INSERT INTO audit_events(event_uuid,event_type,occurred_at,source_dataset,synthetic,raw_record,ground_truth,record_sha256,actor)
                VALUES(:id,:typ,:ts,:src,:syn,CAST(:raw AS jsonb),CAST(:truth AS jsonb),:hash,:actor)
                ON CONFLICT(event_uuid) DO NOTHING RETURNING id"""),
                {"id":str(event_uuid),"typ":str(record.get("event_type", "network_event")),"ts":event_time,"src":source,"syn":synthetic,"raw":json.dumps(record,default=str),"truth":json.dumps(ground_truth,default=str),"hash":record_hash,"actor":user}).first()
            if not inserted:
                duplicates += 1
                continue
            entities = extract_entities(record)
            ids = []
            for typ, value in entities:
                ent_id = db.execute(text("""INSERT INTO entities(entity_uuid,entity_type,canonical_value,first_seen,last_seen,observation_count,synthetic)
                    VALUES(:id,:typ,:val,COALESCE(CAST(:ts AS timestamptz),now()),COALESCE(CAST(:ts AS timestamptz),now()),1,:syn)
                    ON CONFLICT(entity_type,canonical_value) DO UPDATE SET last_seen=GREATEST(entities.last_seen,EXCLUDED.last_seen), observation_count=entities.observation_count+1
                    RETURNING entity_uuid"""), {"id":str(uuid.uuid4()),"typ":typ,"val":value,"ts":event_time,"syn":synthetic}).scalar_one()
                ids.append((typ,value,str(ent_id)))
            # Only direct relationships observed in a single network flow are created.
            normalized_record = {str(k).strip().lower().replace(" ","_"):v for k,v in record.items()}
            source_ip = next((normalized_record.get(k) for k in ("src_ip","source_ip","srcip") if normalized_record.get(k)),None)
            destination_ip = next((normalized_record.get(k) for k in ("dst_ip","destination_ip","dstip") if normalized_record.get(k)),None)
            if source_ip and destination_ip:
                try:
                    from ipaddress import ip_address
                    source_ip=str(ip_address(str(source_ip).strip())); destination_ip=str(ip_address(str(destination_ip).strip()))
                except ValueError:
                    source_ip=destination_ip=None
                src = next((x for x in ids if x[0]=="ip" and x[1]==source_ip),None)
                dst = next((x for x in ids if x[0]=="ip" and x[1]==destination_ip),None)
                if src and dst:
                    rel_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"norvex-relationship:{event_uuid}:{src[2]}:{dst[2]}"))
                    db.execute(text("""INSERT INTO relationships(relationship_uuid,source_entity_uuid,target_entity_uuid,relationship_type,origin,evidence_event_uuid,synthetic)
                      VALUES(:rid,:src,:dst,'CONNECTED_TO','direct_observation',:ev,:syn) ON CONFLICT DO NOTHING"""),{"rid":rel_id,"src":src[2],"dst":dst[2],"ev":str(event_uuid),"syn":synthetic})
            # Events sharing case_reference are grouped into the same investigation case.
            case_ref = str(record.get("case_reference") or record.get("case_id") or event_uuid)
            case_uuid = uuid.uuid5(uuid.NAMESPACE_URL, f"norvex-case:{case_ref}")
            case_ids.add(str(case_uuid))
            title = str(record.get("title") or f"Investigation {case_ref}")[:240]
            description = json.dumps(safe_context, default=str, separators=(",", ":"))
            db.execute(text("INSERT INTO cases(case_uuid,title,description,severity,status,created_at,synthetic) VALUES(:id,:title,:desc,:sev,'open',COALESCE(CAST(:ts AS timestamptz),now()),:syn) ON CONFLICT(case_uuid) DO UPDATE SET updated_at=now()"),
                {"id":str(case_uuid),"title":title,"desc":description,"sev":str(record.get("severity","unknown")),"ts":event_time,"syn":synthetic})
            evidence_uuid = uuid.uuid5(uuid.NAMESPACE_URL, f"norvex-evidence:{event_uuid}")
            db.execute(text("INSERT INTO evidence(evidence_uuid,case_uuid,audit_event_uuid,evidence_type,description,source_reference,integrity_sha256,synthetic) VALUES(:id,:case,:event,:typ,:desc,:src,:hash,:syn)"),
                {"id":str(evidence_uuid),"case":str(case_uuid),"event":str(event_uuid),"typ":str(record.get("event_type","network_event")),"desc":title,"src":str(source),"hash":record_hash,"syn":synthetic})
            memory_uuid = uuid.uuid5(uuid.NAMESPACE_URL, f"norvex-memory:{event_uuid}")
            memory_content = f"{title}. {description}"
            db.execute(text("INSERT INTO memories(memory_uuid,case_uuid,memory_type,content,verification_status,confidence,source_references) VALUES(:id,:case,'case_summary',:content,'unverified',0.0,CAST(:refs AS jsonb))"),
                {"id":str(memory_uuid),"case":str(case_uuid),"content":memory_content,"refs":json.dumps([str(event_uuid),str(evidence_uuid)])})
            # Event-mediated links are grounded in a single observed record. They do not
            # assert that every co-mentioned entity communicated with every other entity.
            graph_rows.append({"event_id":str(event_uuid),"case_id":str(case_uuid),"event_type":str(record.get("event_type","network_event")),"title":title,"synthetic":synthetic,"entities":[{"id":eid,"type":typ,"value":value,"synthetic":synthetic} for typ,value,eid in ids],"src_id":src[2] if source_ip and destination_ip and src else None,"dst_id":dst[2] if source_ip and destination_ip and dst else None})
            count += 1
        if graph_rows:
            driver.execute_query("""
                UNWIND $rows AS row
                MERGE (ev:ObservedEvent {event_uuid:row.event_id})
                SET ev.event_type=row.event_type, ev.synthetic=row.synthetic
                MERGE (c:Case {case_uuid:row.case_id})
                SET c.title=row.title, c.synthetic=row.synthetic
                MERGE (ev)-[:SUPPORTS_CASE]->(c)
                WITH row, ev
                UNWIND row.entities AS ent
                MERGE (e:Entity {entity_uuid:ent.id})
                SET e.entity_type=ent.type, e.canonical_value=ent.value, e.synthetic=ent.synthetic
                MERGE (e)-[:OBSERVED_IN]->(ev)
                WITH DISTINCT row
                WHERE row.src_id IS NOT NULL AND row.dst_id IS NOT NULL
                MATCH (src:Entity {entity_uuid:row.src_id})
                MATCH (dst:Entity {entity_uuid:row.dst_id})
                MERGE (src)-[r:CONNECTED_TO {evidence_event_uuid:row.event_id}]->(dst)
                SET r.origin='direct_observation', r.synthetic=row.synthetic
            """, rows=graph_rows)
    db.commit()
    return {"ingested":count,"duplicates_skipped":duplicates,"cases_touched":len(case_ids),"evidence_created":count,"memory_records_created":count,"message":"Events, cases, evidence and entity observations processed. Dataset labels are isolated from investigation memory. Embeddings are populated by consolidation.","synthetic_records":sum(bool(r.get("synthetic",False)) for r in records if isinstance(r,dict))}


@app.post("/api/ingest/csv")
async def ingest_csv(request: Request, db=Depends(get_db), user: str = Depends(require_user)):
    if request.headers.get("content-type", "").split(";")[0].lower() != "text/csv":
        raise HTTPException(415, "Expected text/csv")
    raw = bytearray()
    async for part in request.stream():
        if len(raw) + len(part) > 8 * 1024 * 1024:
            raise HTTPException(413, "Maximum CSV size is 8 MiB")
        raw.extend(part)
    return await run_in_threadpool(process_csv, raw, db, user)


def process_csv(raw, db, user):
    try:
        content = raw.decode("utf-8-sig")
        if "\x00" in content:
            raise HTTPException(400, "Invalid CSV character")
        reader = csv.reader(io.StringIO(content), strict=True)
        headers = [h.strip() for h in next(reader, [])]
        keys = {h.lower().replace(" ", "_") for h in headers}
        if (not 1 <= len(headers) <= 128 or len(keys) != len(headers)
                or any(not h or len(h) > 128 for h in headers)
                or keys.intersection({"synthetic", "raw_source", "source_dataset", "event_type"})):
            raise HTTPException(400, "Missing, duplicate or reserved CSV column")
        rows = []
        for values in reader:
            if not values:
                continue
            if len(rows) >= 5000:
                raise HTTPException(413, "Maximum 5,000 rows per upload")
            if len(values) != len(headers):
                raise HTTPException(400, "Inconsistent CSV row width")
            rows.append(dict(zip(headers, values)))
    except (UnicodeError, csv.Error):
        raise HTTPException(400, "Expected a valid UTF-8 CSV") from None

    if not rows:
        raise HTTPException(400, "CSV contains no data rows")

    normalized = []

    for original_row in rows:
        if not original_row or not any(
            str(value).strip()
            for value in original_row.values()
            if value is not None
        ):
            continue
        row = {
            str(k).strip(): v.strip() if isinstance(v, str) else v
            for k, v in original_row.items()
            if k is not None
        }

        lower = {str(k).strip().lower().replace(" ", "_"): v for k, v in row.items()}

        timestamp = lower.get("timestamp")
        if timestamp:
            parsed = None
            for fmt in ("%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M"):
                try:
                    parsed = datetime.strptime(timestamp.strip(), fmt)
                    break
                except ValueError:
                    continue
            if parsed is None:
                try:
                    parsed = datetime.fromisoformat(timestamp)
                except ValueError:
                    raise HTTPException(400, "Invalid timestamp") from None
            row["timestamp"] = parsed.isoformat()
        else:
            row.pop("timestamp", None)

        aliases = {
            "source_ip": ("source_ip", "src_ip", "srcip"),
            "destination_ip": ("destination_ip", "dst_ip", "dstip"),
            "source_port": ("source_port", "src_port", "sport"),
            "destination_port": ("destination_port", "dst_port", "dest_port", "dport"),
            "protocol": ("protocol",),
        }

        for target, keys in aliases.items():
            value = next((lower[k] for k in keys if lower.get(k) not in (None, "")), None)
            if value is not None:
                row[target] = value

        normalized.append({
            "source_dataset": "upload.csv",
            "event_type": "network_flow",
            "raw_source": dict(row),
            "synthetic": False,
            **row,
        })

    return ingest_json({"events": normalized}, db, user)

@app.post("/api/memory/consolidate")
def consolidate(limit:int=Query(200,ge=1,le=500), db=Depends(get_db), user:str=Depends(require_user)):
    # Embedding generation is deliberately a separate, resumable batch operation.
    rows=db.execute(text("SELECT id,content FROM memories WHERE embedding IS NULL ORDER BY id LIMIT :lim"),{"lim":max(1,min(limit,1000))}).mappings().all()
    if not rows: return {"processed":0,"remaining":0,"message":"No pending memories"}
    try:
        vectors=embed_many([r['content'] for r in rows])
    except Exception as exc:
        raise HTTPException(503,f"Embedding model unavailable: {type(exc).__name__}")
    if vectors is None or len(vectors) != len(rows) or any(v is None for v in vectors): raise HTTPException(503,"Embedding model unavailable")
    db.execute(
        text("UPDATE memories SET embedding=CAST(:v AS vector) WHERE id=:id"),
        [{"v": str(vector), "id": row["id"]} for row, vector in zip(rows, vectors)],
    )
    db.commit()
    remaining=db.execute(text("SELECT count(*) FROM memories WHERE embedding IS NULL")).scalar_one()
    return {"processed":len(rows),"remaining":remaining,"message":"Memory embeddings generated"}


@app.get("/api/cases")
def cases(
    q: str = "",
    verdict: str = "",
    status: str = "",
    limit: int = 25,
    offset: int = 0,
    db=Depends(get_db),
    user: str = Depends(require_user)
):
    limit = max(1, min(limit, 100))
    offset = max(0, offset)

    q = q.strip()
    verdict = verdict.strip().lower()
    status = status.strip().lower()

    params = {
        "pattern": f"%{q}%",
        "verdict": verdict,
        "status": status,
        "lim": limit,
        "off": offset
    }

    where = """
        WHERE
            (
                :pattern = '%%'
                OR case_uuid::text ILIKE :pattern
                OR COALESCE(title, '') ILIKE :pattern
                OR COALESCE(description, '') ILIKE :pattern
                OR COALESCE(severity, '') ILIKE :pattern
                OR COALESCE(status, '') ILIKE :pattern
                OR COALESCE(verdict, '') ILIKE :pattern
            )
            AND (
                :verdict = ''
                OR LOWER(COALESCE(verdict, '')) = :verdict
            )
            AND (
                :status = ''
                OR LOWER(COALESCE(status, '')) = :status
            )
    """

    total = db.execute(
        text(f"SELECT COUNT(*) FROM cases {where}"),
        params
    ).scalar()

    rows = db.execute(
        text(f"""
            SELECT
                case_uuid,
                title,
                description,
                severity,
                status,
                verdict,
                created_at,
                synthetic
            FROM cases
            {where}
            ORDER BY created_at DESC
            LIMIT :lim OFFSET :off
        """),
        params
    ).mappings().all()

    return {
        "items": [dict(r) for r in rows],
        "total": total or 0,
        "limit": limit,
        "offset": offset
    }



@app.get("/api/memory/search")
def memory_search(q: str = Query(min_length=1,max_length=1000), limit: int = Query(8,ge=1,le=30), db=Depends(get_db), user: str = Depends(require_user)):
    import re

    if not 1 <= len(q.strip()) <= 1000:
        raise HTTPException(422, "Search length must be between 1 and 1000 characters")
    lim = max(1, min(limit, 30))

    # Extract useful indicators: IP addresses, UUIDs and numeric ports.
    terms = re.findall(
        r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
        r"|\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b"
        r"|\b\d{2,5}\b",
        q,
        re.IGNORECASE
    )

    terms = list(dict.fromkeys(terms))

    if not terms:
        terms = [q.strip()]

    conditions = []
    params = {"lim": lim}

    for i, term in enumerate(terms):
        key = f"term_{i}"
        conditions.append(
            f"(content ILIKE :{key} "
            f"OR case_uuid::text ILIKE :{key} "
            f"OR memory_uuid::text ILIKE :{key})"
        )
        params[key] = f"%{term}%"

    exact_sql = f"""
        SELECT
            memory_uuid,
            case_uuid,
            source_references,
            memory_type,
            content,
            verification_status,
            confidence,
            0.0 AS score
        FROM memories
        WHERE {" AND ".join(conditions)}
        ORDER BY created_at DESC
        LIMIT :lim
    """

    exact_rows = db.execute(
        text(exact_sql), params
    ).mappings().all()

    rows = []
    seen = set()

    for row in exact_rows:
        item = dict(row)
        item["match_type"] = "exact"
        rows.append(item)
        seen.add(str(item["memory_uuid"]))

    # Semantic retrieval supplements exact indicator matching.
    vector = embed(q) if len(rows) < lim else None

    if vector:
        vector_sql = """
            SELECT
                memory_uuid,
                case_uuid,
                source_references,
                memory_type,
                content,
                verification_status,
                confidence,
                1 - (embedding <=> CAST(:v AS vector)) AS score
            FROM memories
            WHERE embedding IS NOT NULL
            ORDER BY embedding <=> CAST(:v AS vector)
            LIMIT :lim
        """

        vector_rows = db.execute(
            text(vector_sql),
            {"v": str(vector), "lim": lim}
        ).mappings().all()

        for row in vector_rows:
            item = dict(row)
            key = str(item["memory_uuid"])

            if key not in seen:
                item["match_type"] = "semantic"
                rows.append(item)
                seen.add(key)

            if len(rows) >= lim:
                break

    return {
        "query": q,
        "mode": "hybrid" if vector else "keyword_fallback",
        "filters": {
            "exact_terms": terms
        },
        "results": rows[:lim]
    }

@app.post("/api/investigate")
def investigate(body: InvestigateRequest, db=Depends(get_db), user: str = Depends(require_user)):
    q = body.query.strip()
    if len(q) < 3:
        raise HTTPException(422, "Enter a query")
    # Extract exact observable indicators from the query.
    import re
    import ipaddress

    candidates = []

    for candidate in re.findall(r"(?:\d{1,3}\.){3}\d{1,3}", q):
        try:
            candidates.append(("ip", str(ipaddress.ip_address(candidate))))
        except ValueError:
            pass

    for candidate in re.findall(
        r"(?i)(?<![\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:test|example|com|net|org|io|local)(?![\w-])",
        q
    ):
        candidates.append(("domain", candidate.lower().rstrip(".")))

    for candidate in re.findall(r"(?i)\bhost-[a-z0-9-]+(?:\.[a-z0-9.-]+)?", q):
        candidates.append(("host", candidate.lower()))

    for candidate in re.findall(r"(?i)\buser-[a-z0-9_-]+", q):
        candidates.append(("user", candidate.lower()))

    for candidate in re.findall(r"(?i)\b[a-f0-9]{64}\b", q):
        candidates.append(("file_hash", candidate.lower()))

    for candidate in re.findall(r"(?i)\bport\s+(\d{1,5})\b", q):
        if 0 <= int(candidate) <= 65535:
            candidates.append(("port", str(int(candidate))))

    for candidate in re.findall(r"(?i)\b(TCP|UDP|ICMP)\b", q):
        candidates.append(("protocol", candidate.upper()))

    # Retrieve cases containing exact indicators before semantic ranking.
    exact_fields = {
        "ip": [
            "src_ip", "dst_ip",
            "source_ip", "destination_ip",
            "Source IP", "Destination IP"
        ],
        "domain": ["domain", "Domain"],
        "host": ["hostname", "Host Name"],
        "user": ["username", "User Name"],
        "file_hash": ["sha256", "SHA256", "File Hash"],
        "port": [
            "src_port", "dst_port",
            "source_port", "destination_port",
            "Source Port", "Destination Port"
        ],
        "protocol": ["protocol", "Protocol"],
    }

    protocol_values = {
        "TCP": ["TCP", "6"],
        "UDP": ["UDP", "17"],
        "ICMP": ["ICMP", "1"]
    }

    candidates = sorted(set(candidates))
    if len(candidates) > 16:
        raise HTTPException(422, "Investigate at most 16 indicators at a time")
    exact_groups = []
    exact_params = {}

    for index, (typ, value) in enumerate(candidates):
        field_conditions = []

        accepted_values = (
            protocol_values.get(value, [str(value)])
            if typ == "protocol"
            else [str(value)]
        )

        for field_index, field in enumerate(exact_fields.get(typ, [])):
            for value_index, accepted_value in enumerate(accepted_values):
                key = f"exact_{index}_{field_index}_{value_index}"

                field_conditions.append(
                    f"(CASE WHEN description IS JSON OBJECT THEN description::jsonb ->> '{field}' END) = :{key}"
                )

                exact_params[key] = accepted_value

        if field_conditions:
            exact_groups.append(
                "(" + " OR ".join(field_conditions) + ")"
            )

    exact_found = []

    if exact_groups:
        exact_sql = (
            "SELECT case_uuid, title, description, severity, verdict, "
            "1.0 AS score FROM cases WHERE "
            + " AND ".join(exact_groups)
            + " ORDER BY created_at DESC LIMIT :lim"
        )

        exact_params["lim"] = body.top_k

        exact_found = db.execute(
            text(exact_sql), exact_params
        ).mappings().all()



    vector = None
    found = []
    if len(exact_found) < body.top_k:
        vector = embed(q)

        if vector:
            # Retrieve the best-matching memory for each case, then rank unique cases.
            found = db.execute(text("""
                SELECT case_uuid, title, description, severity, verdict, score
                FROM (
                    SELECT DISTINCT ON (c.case_uuid)
                        c.case_uuid,
                        c.title,
                        c.description,
                        c.severity,
                        c.verdict,
                        1 - (m.embedding <=> CAST(:v AS vector)) AS score
                    FROM memories m
                    JOIN cases c ON c.case_uuid = m.case_uuid
                    WHERE m.embedding IS NOT NULL
                    ORDER BY c.case_uuid, m.embedding <=> CAST(:v AS vector)
                ) AS ranked
                ORDER BY score DESC
                LIMIT :lim
            """), {"v": str(vector), "lim": body.top_k}).mappings().all()
        else:
            found = db.execute(
                text("""
                    SELECT case_uuid, title, description, severity, verdict,
                           0.0 AS score
                    FROM cases
                    WHERE title ILIKE :q OR description ILIKE :q
                    ORDER BY created_at DESC
                    LIMIT :lim
                """),
                {"q": f"%{q}%", "lim": body.top_k}
            ).mappings().all()


    combined = []
    seen_cases = set()

    for row in list(exact_found) + list(found):
        case_id = str(row["case_uuid"])

        if case_id not in seen_cases:
            combined.append(dict(row))
            seen_cases.add(case_id)

    found = combined[:body.top_k]
    _exact_case_ids = {str(r["case_uuid"]) for r in exact_found}
    for _item in found:
        _item["match_type"] = "exact" if str(_item["case_uuid"]) in _exact_case_ids else ("semantic" if vector else "keyword")

    graph_nodes = []
    graph_edges = []
    matched = []
    unmatched = []

    from contextlib import nullcontext
    traverse = candidates and body.max_hops
    with graph_driver() if traverse else nullcontext() as driver:
        if traverse:
            ensure_graph_schema(driver)
        for typ, value in candidates:
            depth = min(body.max_hops, 3)

            if depth == 0:
                graph_nodes.append({
                    "id": f"query:{typ}:{value}",
                    "type": typ,
                    "value": value,
                    "historical_match": False,
                    "graph_traversal": "disabled"
                })
                continue

            cypher = (
                f"MATCH (e:Entity {{entity_type:$typ,canonical_value:$value}}) "
                f"OPTIONAL MATCH p=(e)-[*1..{depth}]-(n:Entity) "
                "WITH e,p,n LIMIT 200 "
                "RETURN e, collect(DISTINCT n) AS neighbours, "
                "collect(DISTINCT p) AS paths"
            )

            result = driver.execute_query(cypher, typ=typ, value=value)

            if not result.records:
                graph_nodes.append({
                    "id": f"query:{typ}:{value}",
                    "type": typ,
                    "value": value,
                    "historical_match": False
                })
                unmatched.append(value)
                continue

            row = result.records[0]
            entity = row["e"]

            graph_nodes.append({
                "id": entity.get("entity_uuid"),
                "type": entity.get("entity_type"),
                "value": entity.get("canonical_value"),
                "historical_match": True
            })
            matched.append(value)

            for neighbour in row["neighbours"]:
                if neighbour:
                    graph_nodes.append({
                        "id": neighbour.get("entity_uuid"),
                        "type": neighbour.get("entity_type"),
                        "value": neighbour.get("canonical_value"),
                        "historical_match": True
                    })

            # Include intermediate observed-event nodes for evidence-backed paths.
            for path in row["paths"]:
                if path:
                    for node in path.nodes:
                        labels = list(node.labels)

                        if "Entity" in labels:
                            node_id = node.get("entity_uuid")
                            node_type = node.get("entity_type")
                            node_value = node.get("canonical_value")
                        elif "ObservedEvent" in labels:
                            node_id = node.get("event_uuid")
                            node_type = "observed_event"
                            node_value = str(node_id)[:12]
                        else:
                            continue

                        graph_nodes.append({
                            "id": node_id,
                            "type": node_type,
                            "value": node_value,
                            "historical_match": True
                        })

                    for rel in path.relationships:
                        def node_key(n):
                            return (
                                n.get("entity_uuid")
                                or n.get("event_uuid")
                                or n.get("case_uuid")
                            )

                        graph_edges.append({
                            "source": node_key(rel.start_node),
                            "target": node_key(rel.end_node),
                            "type": rel.type,
                            "origin": rel.get("origin", "observed_event_context"),
                            "evidence_event_uuid": rel.get("evidence_event_uuid")
                        })

    graph_nodes = list({
        n["id"]: n for n in graph_nodes
    }.values())

    graph_edges = list({
        (
            e.get("source"),
            e.get("target"),
            e["type"],
            e.get("evidence_event_uuid")
        ): e
        for e in graph_edges
    }.values())

    unmatched = [value for value in unmatched if value not in matched]

    return{
        "query": q,
        "assessment": "Needs analyst verification",
        "summary": (
            "Historical matches are investigative leads, not proof. "
            "Verify every relationship against its supporting event."
        ),
        "historical_cases": [dict(r) for r in found],
        "graph": {
            "nodes": graph_nodes,
            "edges": graph_edges
        },
        "matched_indicators": sorted(set(matched)),
        "unmatched_indicators": sorted(set(unmatched)),
        "retrieval": {
            "vector_results": sum(item["match_type"] == "semantic" for item in found),
            "graph_hops_requested": body.max_hops,
            "graph_limit": 200
        }
    }

@app.post("/api/cases/{case_uuid}/verdict")
def submit_verdict(case_uuid:uuid.UUID,body:VerdictRequest,db=Depends(get_db),user:str=Depends(require_user)):
    case_uuid = str(case_uuid)
    allowed={"benign","malicious","suspicious","inconclusive"}
    if body.verdict.lower() not in allowed: raise HTTPException(400,f"Verdict must be one of {sorted(allowed)}")
    row=db.execute(text("SELECT case_uuid FROM cases WHERE case_uuid=:id"),{"id":case_uuid}).first()
    if not row: raise HTTPException(404,"Case not found")
    db.execute(text("INSERT INTO analyst_verdicts(verdict_uuid,case_uuid,analyst,verdict,reason) VALUES(:id,:case,:analyst,:v,:reason)"),{"id":str(uuid.uuid4()),"case":case_uuid,"analyst":user,"v":body.verdict.lower(),"reason":body.reason})
    db.execute(text("UPDATE cases SET verdict=:v,updated_at=now() WHERE case_uuid=:id"),{"v":body.verdict.lower(),"id":case_uuid})
    db.commit()
    return {"saved":True,"case_uuid":case_uuid,"verdict":body.verdict.lower(),"note":"Verdict stored as analyst feedback; memory consolidation is a separate auditable operation."}

@app.get("/api/audit")
def audit(limit:int=Query(100,ge=1,le=500),db=Depends(get_db),user:str=Depends(require_user)):
    safe_limit=max(1,min(limit,500))
    rows=db.execute(text("SELECT event_uuid,event_type,occurred_at,ingested_at,source_dataset,synthetic,record_sha256,actor FROM audit_events ORDER BY id DESC LIMIT :lim"),{"lim":safe_limit}).mappings().all()
    verdicts=db.execute(text("SELECT verdict_uuid,case_uuid,analyst,verdict,reason,created_at FROM analyst_verdicts ORDER BY id DESC LIMIT :lim"),{"lim":safe_limit}).mappings().all()
    return {"items":[dict(r) for r in rows],"verdicts":[dict(r) for r in verdicts]}

frontend = PROJECT_ROOT / "frontend" / "dist"
if (frontend / "index.html").is_file():
    app.mount("/", StaticFiles(directory=frontend, html=True), name="frontend")
