import os
import secrets
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
with patch.dict(os.environ, DATABASE_URL="postgresql+psycopg://localhost/test",
                NEO4J_PASSWORD=secrets.token_hex(),
                ADMIN_USERNAME="tester", ADMIN_PASSWORD=secrets.token_hex()):
    from app import main
    from app.security import create_token


class ApiTests(unittest.TestCase):
    def setUp(self):
        main.login_attempts.clear()
        self.client = TestClient(main.app, base_url="http://127.0.0.1")
        self.addCleanup(self.client.close)
        self.db = Mock()
        main.app.dependency_overrides[main.get_db] = lambda: self.db
        self.addCleanup(main.app.dependency_overrides.clear)
        self.auth = {"Authorization": "Bearer " + create_token("tester")}
        self.csv = {**self.auth, "Content-Type": "text/csv"}

    def test_login(self):
        response = self.client.post("/api/auth/login", json={
            "username": "tester", "password": main.settings.admin_password})
        token = response.json()["access_token"]
        me = self.client.get("/api/auth/me", headers={"Authorization": "Bearer " + token})
        self.assertEqual(me.json()["username"], "tester")
        self.assertEqual(me.headers["cache-control"], "no-store")
        self.assertEqual(me.headers["x-frame-options"], "DENY")

    def test_validation_privacy(self):
        r = self.client.post("/api/auth/login", json={"username": "", "password": "private-example"})
        self.assertEqual(r.status_code, 422)
        self.assertNotIn("private-example", r.text)

    def test_auth_required(self):
        for path in ("stats", "audit", "cases", "auth/me"):
            self.assertEqual(self.client.get("/api/" + path).status_code, 401)
        other = {"Authorization": "Bearer " + create_token("other")}
        self.assertEqual(self.client.get("/api/auth/me", headers=other).status_code, 401)

    def test_throttle(self):
        for i in range(11):
            r = self.client.post("/api/auth/login", json={"username":"tester","password":"wrong"})
            self.assertEqual(r.status_code, 401 if i < 10 else 429)

    def test_csv(self):
        with patch.object(main, "ingest_json", return_value={"ingested":1}) as ingest:
            r = self.client.post("/api/ingest/csv", headers=self.csv, content="Src IP,Label\n192.0.2.1,test")
            self.assertEqual(r.status_code, 200)
            event = ingest.call_args.args[0]["events"][0]
            self.assertEqual(event["source_ip"], "192.0.2.1")
            self.assertNotIn("Label", str(main.strip_ground_truth(event)))

    def test_csv_rejection(self):
        for raw in [b"", b"src,Src\na,b", b"a,b\n1", b"synthetic\ntrue",
                    b"a\n\xff", b"a\n\x00", b'timestamp\nbad', b'a\n"open']:
            r = self.client.post("/api/ingest/csv", headers=self.csv, content=raw)
            self.assertEqual(r.status_code, 400)
        r = self.client.post("/api/ingest/csv", headers=self.csv, content="a\n"+"1\n"*5001)
        self.assertEqual(r.status_code, 413)
        self.db.execute.assert_not_called()

    def test_limits(self):
        r = self.client.post("/api/auth/login", content=b"x"*33000)
        self.assertEqual(r.status_code, 413)
        self.assertEqual(self.client.post("/api/ingest/csv", headers=self.auth, json={}).status_code,415)
        r = self.client.post("/api/ingest/json", headers=self.auth, json={"events":[None]})
        self.assertEqual(r.status_code,400)
        r = self.client.post("/api/memory/consolidate?limit=501", headers=self.auth)
        self.assertEqual(r.status_code,422)

    def test_empty_consolidation(self):
        self.db.execute.return_value.mappings.return_value.all.return_value = []
        r = self.client.post("/api/memory/consolidate?limit=200", headers=self.auth)
        self.assertEqual(r.status_code,200)

    def test_dashboard(self):
        if not (main.frontend / "index.html").exists():
            self.skipTest("Build the frontend first")
        for path in ("/", "/app.css", "/app.js"):
            self.assertEqual(self.client.get(path).status_code,200)
        self.assertEqual(self.client.get("/.env").status_code,404)

    def test_exact_match_skips_model(self):
        self.db.execute.return_value.mappings.return_value.all.return_value = [{"case_uuid":"example"}]
        with patch.object(main,"embed") as encode, patch.object(main,"graph_driver") as graph:
            result = self.client.post("/api/investigate", headers=self.auth,
                                      json={"query":"192.0.2.1","max_hops":0,"top_k":1})
            self.assertEqual(result.json()["retrieval"]["vector_results"],0)
            self.assertEqual(result.json()["historical_cases"][0]["match_type"],"exact")
            encode.assert_not_called()
            graph.assert_not_called()

    def test_semantic_search(self):
        self.db.execute.return_value.mappings.return_value.all.return_value = [{"case_uuid":"example"}]
        with patch.object(main,"embed",return_value=[0.1]*384) as encode:
            result = self.client.post("/api/investigate", headers=self.auth,
                                      json={"query":"unusual login"})
            self.assertEqual(result.json()["retrieval"]["vector_results"],1)
            encode.assert_called_once()

    def test_invalid_verdict_id(self):
        result = self.client.post("/api/cases/invalid/verdict", headers=self.auth,
                                  json={"verdict":"benign","reason":"reviewed"})
        self.assertEqual(result.status_code,422)
        self.db.execute.assert_not_called()

    def test_bad_event_fields(self):
        for event in [{"timestamp":"unknown"}, {"source_dataset":[]}, {"data":"x"*65537}]:
            r = self.client.post("/api/ingest/json", headers=self.auth, json={"events":[event]})
            self.assertEqual(r.status_code,400)
        self.db.execute.assert_not_called()

    def test_long_event_stays_valid_json(self):
        import json
        event = {"message":"x"*9000, "label":"test", "synthetic":True}
        with patch.object(main,"graph_driver"), patch.object(main,"ensure_graph_schema"):
            result = self.client.post("/api/ingest/json", headers=self.auth, json={"events":[event]})
        self.assertEqual(result.json()["ingested"],1)
        case = next(args.args[1] for args in self.db.execute.call_args_list
                    if "INSERT INTO cases" in str(args.args[0]))
        description = json.loads(case["desc"])
        self.assertEqual(description["message"],event["message"])
        self.assertNotIn("label",description)

    def test_guard_headers(self):
        for r in (self.client.get("/api/health",headers={"Host":"untrusted.invalid"}),
                  self.client.post("/api/auth/login",content=b"x"*33000)):
            self.assertIn(r.status_code, (400,413))
            self.assertEqual(r.headers["cache-control"],"no-store")
            self.assertIn("frame-ancestors 'none'",r.headers["content-security-policy"])

    def test_live_frontend_configuration(self):
        self.assertEqual(self.client.get("/").status_code,200)
        js=self.client.get("/app.js").text
        self.assertIn("API:'/api'",js)
        self.assertIn("'Content-Type':'text/csv'",js)
        for term in ("mock-token","localStorage","new FormData","MOCK:true"):
            self.assertNotIn(term,js)
        for path in ("/.env","/backend/init.sql","/scripts/test_integration.py"):
            self.assertEqual(self.client.get(path).status_code,404)

    def test_revoke_session(self):
        self.assertEqual(self.client.post("/api/auth/logout",headers=self.auth).status_code,200)
        self.assertEqual(self.client.get("/api/auth/me",headers=self.auth).status_code,401)

    def test_session_expiry(self):
        from app import security
        with patch.object(security,"monotonic",return_value=security.monotonic()+2701):
            self.assertEqual(self.client.get("/api/auth/me",headers=self.auth).status_code,401)
