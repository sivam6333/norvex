import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'backend'))
from app.memory import extract_entities, sha256_json

import unittest


class MemoryTests(unittest.TestCase):
    def test_extracts_only_explicit_observables(self):
        row={'src_ip':'192.0.2.10','dst_ip':'198.51.100.20','hostname':'HOST-1','username':'Alice','domain':'Example.Test','dst_port':'443','protocol':'tcp'}
        found=set(extract_entities(row))
        assert ('ip','192.0.2.10') in found
        assert ('ip','198.51.100.20') in found
        assert ('host','host-1') in found
        assert ('user','alice') in found
        assert ('domain','example.test') in found
        assert ('port','443') in found
        assert ('protocol','TCP') in found

    def test_invalid_ip_is_not_created(self):
        assert not any(t=='ip' for t,_ in extract_entities({'src_ip':'999.999.999.999'}))

    def test_hash_is_deterministic(self):
        assert sha256_json({'b':2,'a':1}) == sha256_json({'a':1,'b':2})

    def test_port_range(self):
        assert ("port", "0") in extract_entities({"dst_port": 0})
        for value in (-1, 65536, 12.5, "invalid"):
            assert not extract_entities({"dst_port": value})


    def test_batch_contract(self):
        from unittest.mock import Mock, patch
        from app import memory
        model = Mock()
        model.encode.return_value.shape = (2, 384)
        model.encode.return_value.tolist.return_value = [[0.0] * 384] * 2
        with patch.object(memory, "_get_model", return_value=model):
            assert len(memory.embed_many(["first", "second"])) == 2
            model.encode.assert_called_once_with(
                ["first", "second"], batch_size=64,
                normalize_embeddings=True, show_progress_bar=False
            )
            assert memory.embed_many([]) == []
