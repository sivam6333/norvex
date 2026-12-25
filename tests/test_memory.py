import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'backend'))
from app.memory import extract_entities, sha256_json

def test_extracts_only_explicit_observables():
    row={'src_ip':'192.0.2.10','dst_ip':'198.51.100.20','hostname':'HOST-1','username':'Alice','domain':'Example.Test','dst_port':'443','protocol':'tcp'}
    found=set(extract_entities(row))
    assert ('ip','192.0.2.10') in found
    assert ('ip','198.51.100.20') in found
    assert ('host','host-1') in found
    assert ('user','alice') in found
    assert ('domain','example.test') in found
    assert ('port','443') in found
    assert ('protocol','TCP') in found

def test_invalid_ip_is_not_created():
    assert not any(t=='ip' for t,_ in extract_entities({'src_ip':'999.999.999.999'}))

def test_hash_is_deterministic():
    assert sha256_json({'b':2,'a':1}) == sha256_json({'a':1,'b':2})
