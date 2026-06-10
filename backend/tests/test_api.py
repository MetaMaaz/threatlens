def test_health(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_login_and_me(client, auth_headers):
    r = client.get("/api/auth/me", headers=auth_headers)
    assert r.status_code == 200
    assert r.json()["username"] == "admin"


def test_login_bad_password(client):
    r = client.post("/api/auth/login", data={"username": "admin", "password": "wrong"})
    assert r.status_code == 401


def test_protected_requires_auth(client):
    assert client.get("/api/iocs").status_code == 401


def test_create_and_enrich_ioc(client, auth_headers):
    r = client.post("/api/iocs", json={"value": "203.0.113.55"}, headers=auth_headers)
    assert r.status_code == 201
    body = r.json()
    assert body["type"] == "ipv4"
    assert 0 <= body["threat_score"] <= 100
    assert body["enrichment"] is not None
    assert body["risk_level"] in {"Low", "Medium", "High", "Critical"}


def test_invalid_ioc_rejected(client, auth_headers):
    r = client.post("/api/iocs", json={"value": "###not-an-ioc###"}, headers=auth_headers)
    assert r.status_code == 422


def test_rbac_user_list_forbidden_for_analyst(client, auth_headers):
    # create analyst
    client.post("/api/users", json={"username": "analyst2", "email": "a2@x.io",
                "password": "analyst123", "role": "analyst"}, headers=auth_headers)
    tok = client.post("/api/auth/login", data={"username": "analyst2", "password": "analyst123"}).json()["access_token"]
    h = {"Authorization": f"Bearer {tok}"}
    assert client.get("/api/users", headers=h).status_code == 403


def test_search_and_dashboard(client, auth_headers):
    client.post("/api/iocs", json={"value": "198.51.100.23"}, headers=auth_headers)
    assert client.get("/api/search?q=198.51", headers=auth_headers).status_code == 200
    assert client.get("/api/dashboard/stats", headers=auth_headers).status_code == 200


def test_tag_search_matches_multi_tag_iocs(client, auth_headers):
    client.post("/api/iocs", json={"value": "tagged-one.example-test.com",
                "tags": ["spearphish"]}, headers=auth_headers)
    client.post("/api/iocs", json={"value": "tagged-two.example-test.com",
                "tags": ["spearphish", "bec", "campaign-x"]}, headers=auth_headers)
    r = client.get("/api/search", params={"tag": "spearphish"}, headers=auth_headers)
    assert r.status_code == 200
    values = {x["value"] for x in r.json()}
    assert {"tagged-one.example-test.com", "tagged-two.example-test.com"} <= values


def test_inactive_user_cannot_login(client, auth_headers):
    client.post("/api/users", json={"username": "leaver", "email": "leaver@x.io",
                "password": "leaver123", "role": "analyst"}, headers=auth_headers)
    # Deactivate directly in the DB (no deactivation endpoint in scope).
    from app.database import SessionLocal
    from app.models import User
    db = SessionLocal()
    u = db.query(User).filter(User.username == "leaver").first()
    u.is_active = False
    db.commit()
    db.close()
    r = client.post("/api/auth/login", data={"username": "leaver", "password": "leaver123"})
    assert r.status_code == 401
