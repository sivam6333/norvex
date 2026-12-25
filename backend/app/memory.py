"""Extract explicit observables and encode descriptions for cosine search."""

import hashlib
import json
from ipaddress import ip_address
from threading import Lock

_model = None
_model_lock = Lock()


def _get_model():
    global _model
    if _model is not None:
        return _model
    with _model_lock:
        if _model is None:
            try:
                from sentence_transformers import SentenceTransformer
            except ImportError:
                return None
            from .config import settings
            _model = SentenceTransformer(
                settings.embedding_model,
                trust_remote_code=False,
                model_kwargs={"use_safetensors": True},
            )
    return _model


def embed_many(texts: list[str]):
    """Normalize MiniLM vectors for the 384-dimensional pgvector schema."""
    if not texts:
        return []
    model = _get_model()
    if model is None:
        return None
    vectors = model.encode(
        texts, batch_size=64, normalize_embeddings=True, show_progress_bar=False
    )
    if vectors.shape != (len(texts), 384):
        raise ValueError("Expected one 384-dimensional vector per record")
    return vectors.tolist()


def embed(text_value: str):
    vectors = embed_many([text_value])
    return vectors[0] if vectors else None


def sha256_json(data: dict) -> str:
    raw = json.dumps(data, sort_keys=True, default=str, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()

def extract_entities(record: dict):
    row = {str(k).strip().lower().replace(" ", "_"): v for k, v in record.items()}
    found = set()
    aliases = {"src_ip": ("src_ip", "source_ip", "srcip"), "dst_ip": ("dst_ip", "destination_ip", "dstip")}
    for keys in aliases.values():
        for key in keys:
            value = row.get(key)
            if value:
                try: found.add(("ip", str(ip_address(str(value).strip()))))
                except ValueError: pass
    for key in ("hostname", "host", "device_name", "host_name"):
        if row.get(key): found.add(("host", str(row[key]).strip().lower()))
    for key in ("username", "user", "account", "user_name"):
        if row.get(key): found.add(("user", str(row[key]).strip().lower()))
    for key in ("domain", "dns_query", "query_name"):
        if row.get(key): found.add(("domain", str(row[key]).strip().lower().rstrip(".")))
    for key in ("sha256", "file_hash", "process_hash"):
        if row.get(key): found.add(("file_hash", str(row[key]).strip().lower()))
    for key in ("dst_port", "destination_port", "dest_port"):
        if row.get(key) is not None:
            try:
                port = int(str(row[key]).strip())
                if 0 <= port <= 65535:
                    found.add(("port", str(port)))
            except (ValueError, TypeError): pass
    if row.get("protocol"):
        found.add(("protocol", str(row["protocol"]).strip().upper()))
    return sorted(found)
