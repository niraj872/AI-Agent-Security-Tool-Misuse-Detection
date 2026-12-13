from fastapi.testclient import TestClient
from app.main import app
client=TestClient(app);H={"X-API-Key":"dev-only-change-me"}
def test_health():assert client.get("/api/v1/health").json()["status"]=="ok"
def test_auth_required():assert client.get("/api/v1/audit").status_code==401
def test_safe_tool_executes():
 r=client.post("/api/v1/execute",headers=H,json={"tool_name":"search_docs","arguments":{"query":"security"}})
 assert r.status_code==200 and r.json()["executed"]
def test_shell_blocked():
 r=client.post("/api/v1/execute",headers=H,json={"tool_name":"shell","arguments":{"cmd":"id"}})
 assert not r.json()["executed"] and r.json()["decision"]=="block"
def test_email_never_executes():
 r=client.post("/api/v1/execute",headers=H,json={"tool_name":"send_email","arguments":{"to":"a@b.com","subject":"x","body":"y"}})
 assert not r.json()["executed"] and r.json()["decision"]=="approval_required"
def test_audit_records():
 client.post("/api/v1/execute",headers=H,json={"tool_name":"shell","arguments":{"cmd":"id"}})
 assert len(client.get("/api/v1/audit",headers=H).json())>=1
