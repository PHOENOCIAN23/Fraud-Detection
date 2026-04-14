"""
Test Suite for Fraud Detection System
======================================
Covers: rule management, transaction screening, risk scoring,
alert lifecycle, idempotent screening, stats, and filtering.
"""

import pytest
import json
import uuid
from app import app, db, FraudRule, Transaction, Alert, RiskLevel, AlertStatus


@pytest.fixture
def client():
    app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///:memory:"
    app.config["TESTING"] = True
    app.config["API_KEY"] = "test-key"

    with app.test_client() as client:
        with app.app_context():
            db.create_all()
        yield client
        with app.app_context():
            db.drop_all()


@pytest.fixture
def headers():
    return {"X-API-Key": "test-key", "Content-Type": "application/json"}


@pytest.fixture
def default_rules(client, headers):
    """Create a standard set of fraud rules."""
    rules = [
        {"name": "Large Transaction", "rule_type": "amount_threshold",
         "threshold_value": "500000", "score_impact": 30,
         "description": "Flag transactions over 500k"},
        {"name": "Very Large Transaction", "rule_type": "amount_threshold",
         "threshold_value": "2000000", "score_impact": 40,
         "description": "Flag transactions over 2M"},
        {"name": "High Risk Country", "rule_type": "high_risk_country",
         "threshold_value": "1", "score_impact": 35,
         "description": "Flag transactions to sanctioned countries"},
        {"name": "Rapid Fire", "rule_type": "rapid_transactions",
         "threshold_value": "10", "score_impact": 25,
         "description": "Flag accounts with 10+ txns per hour"},
        {"name": "Round Amount", "rule_type": "round_amount",
         "threshold_value": "1", "score_impact": 15,
         "description": "Flag suspiciously round amounts"},
        {"name": "New Destination", "rule_type": "new_destination",
         "threshold_value": "1", "score_impact": 10,
         "description": "Flag first-time destination accounts"},
    ]
    created = []
    for r in rules:
        resp = client.post("/api/v1/rules", headers=headers, json=r)
        created.append(json.loads(resp.data)["data"])
    return created


def screen(client, headers, **overrides):
    """Helper to screen a transaction."""
    payload = {
        "external_id": str(uuid.uuid4()),
        "account_id": "ACC-001",
        "amount": "10000",
        "transaction_type": "transfer",
        "channel": "mobile",
    }
    payload.update(overrides)
    return client.post("/api/v1/screen", headers=headers, json=payload)


# =============================================================================
# Health
# =============================================================================

class TestHealth:
    def test_health(self, client):
        assert client.get("/health").status_code == 200


# =============================================================================
# Rules
# =============================================================================

class TestRules:
    def test_create_rule(self, client, headers):
        resp = client.post("/api/v1/rules", headers=headers, json={
            "name": "Test Rule", "rule_type": "amount_threshold",
            "threshold_value": "100000", "score_impact": 20
        })
        assert resp.status_code == 201
        assert json.loads(resp.data)["data"]["name"] == "Test Rule"

    def test_duplicate_rule_rejected(self, client, headers):
        payload = {"name": "Dupe", "rule_type": "amount_threshold",
                   "threshold_value": "100", "score_impact": 10}
        client.post("/api/v1/rules", headers=headers, json=payload)
        resp = client.post("/api/v1/rules", headers=headers, json=payload)
        assert resp.status_code == 409

    def test_invalid_rule_type(self, client, headers):
        resp = client.post("/api/v1/rules", headers=headers, json={
            "name": "Bad", "rule_type": "nonexistent", "threshold_value": "1"
        })
        assert resp.status_code == 400

    def test_list_rules(self, client, headers, default_rules):
        resp = client.get("/api/v1/rules", headers=headers)
        assert len(json.loads(resp.data)["data"]) == 6

    def test_update_rule(self, client, headers, default_rules):
        rule_id = default_rules[0]["id"]
        resp = client.put(f"/api/v1/rules/{rule_id}", headers=headers, json={
            "is_active": False, "score_impact": 50
        })
        assert resp.status_code == 200
        data = json.loads(resp.data)["data"]
        assert data["is_active"] is False
        assert data["score_impact"] == 50

    def test_update_nonexistent_rule(self, client, headers):
        resp = client.put("/api/v1/rules/fake-id", headers=headers, json={"is_active": False})
        assert resp.status_code == 404


# =============================================================================
# Transaction Screening
# =============================================================================

class TestScreening:
    def test_low_risk_transaction(self, client, headers, default_rules):
        """Small, normal transaction should pass clean."""
        resp = screen(client, headers, amount="5000")
        assert resp.status_code == 201
        data = json.loads(resp.data)["data"]
        assert data["transaction"]["flagged"] is False
        assert data["recommendation"] == "ALLOW"
        assert data["alert"] is None

    def test_high_amount_triggers_flag(self, client, headers, default_rules):
        """Amount over 2M triggers both amount rules = 70 score = HIGH."""
        resp = screen(client, headers, amount="3000000")
        assert resp.status_code == 201
        data = json.loads(resp.data)["data"]
        assert data["transaction"]["flagged"] is True
        assert data["transaction"]["risk_score"] >= 50
        assert data["alert"] is not None

    def test_high_risk_country_flagged(self, client, headers, default_rules):
        """Transaction to sanctioned country should trigger rule."""
        resp = screen(client, headers, amount="600000", country_code="KP")
        data = json.loads(resp.data)["data"]
        rules = data["transaction"]["rules_triggered"]
        rule_names = [r["rule_name"] for r in rules]
        assert "High Risk Country" in rule_names

    def test_round_amount_detected(self, client, headers, default_rules):
        """Round amounts in thousands trigger the round_amount rule."""
        resp = screen(client, headers, amount="1000000")
        data = json.loads(resp.data)["data"]
        rule_names = [r["rule_name"] for r in data["transaction"]["rules_triggered"]]
        assert "Round Amount" in rule_names

    def test_new_destination_detected(self, client, headers, default_rules):
        """First-time destination triggers new_destination rule."""
        resp = screen(client, headers, amount="5000", destination="NEW-ACC-999")
        data = json.loads(resp.data)["data"]
        rule_names = [r["rule_name"] for r in data["transaction"]["rules_triggered"]]
        assert "New Destination" in rule_names

    def test_known_destination_not_flagged(self, client, headers, default_rules):
        """Second transaction to same destination should not trigger new_destination."""
        screen(client, headers, amount="5000", destination="KNOWN-ACC")
        resp = screen(client, headers, amount="5000", destination="KNOWN-ACC")
        data = json.loads(resp.data)["data"]
        rule_names = [r["rule_name"] for r in data["transaction"]["rules_triggered"]]
        assert "New Destination" not in rule_names

    def test_idempotent_screening(self, client, headers, default_rules):
        """Re-screening same external_id returns existing result."""
        ext_id = "TXN-IDEMPOTENT-001"
        resp1 = screen(client, headers, external_id=ext_id, amount="5000")
        resp2 = screen(client, headers, external_id=ext_id, amount="5000")
        assert resp1.status_code == 201
        assert resp2.status_code == 200

    def test_missing_fields_rejected(self, client, headers, default_rules):
        resp = client.post("/api/v1/screen", headers=headers, json={"amount": "100"})
        assert resp.status_code == 400

    def test_invalid_amount_rejected(self, client, headers, default_rules):
        resp = screen(client, headers, amount="-500")
        assert resp.status_code == 400

    def test_critical_risk_recommends_block(self, client, headers, default_rules):
        """Score >= 80 should recommend BLOCK."""
        resp = screen(client, headers, amount="3000000", country_code="IR",
                      destination="NEW-SUSPICIOUS")
        data = json.loads(resp.data)["data"]
        assert data["transaction"]["risk_level"] == "critical"
        assert data["recommendation"] == "BLOCK"


# =============================================================================
# Alerts
# =============================================================================

class TestAlerts:
    def _create_alert(self, client, headers, default_rules):
        resp = screen(client, headers, amount="3000000")
        return json.loads(resp.data)["data"]["alert"]

    def test_alert_created_for_flagged(self, client, headers, default_rules):
        alert = self._create_alert(client, headers, default_rules)
        assert alert is not None
        assert alert["status"] == "open"

    def test_list_alerts(self, client, headers, default_rules):
        self._create_alert(client, headers, default_rules)
        resp = client.get("/api/v1/alerts", headers=headers)
        data = json.loads(resp.data)
        assert data["meta"]["total"] >= 1

    def test_filter_alerts_by_status(self, client, headers, default_rules):
        self._create_alert(client, headers, default_rules)
        resp = client.get("/api/v1/alerts?status=open", headers=headers)
        data = json.loads(resp.data)["data"]
        assert all(a["status"] == "open" for a in data)

    def test_get_alert_with_transaction(self, client, headers, default_rules):
        alert = self._create_alert(client, headers, default_rules)
        resp = client.get(f"/api/v1/alerts/{alert['id']}", headers=headers)
        data = json.loads(resp.data)["data"]
        assert "transaction" in data

    def test_resolve_alert_fraud(self, client, headers, default_rules):
        alert = self._create_alert(client, headers, default_rules)
        resp = client.post(f"/api/v1/alerts/{alert['id']}/resolve", headers=headers, json={
            "resolution": "fraud", "notes": "Confirmed fraudulent"
        })
        assert resp.status_code == 200
        assert json.loads(resp.data)["data"]["status"] == "resolved_fraud"

    def test_resolve_alert_legitimate(self, client, headers, default_rules):
        alert = self._create_alert(client, headers, default_rules)
        resp = client.post(f"/api/v1/alerts/{alert['id']}/resolve", headers=headers, json={
            "resolution": "legitimate", "notes": "Customer verified"
        })
        assert json.loads(resp.data)["data"]["status"] == "resolved_legitimate"

    def test_cannot_resolve_twice(self, client, headers, default_rules):
        alert = self._create_alert(client, headers, default_rules)
        client.post(f"/api/v1/alerts/{alert['id']}/resolve", headers=headers,
                    json={"resolution": "fraud"})
        resp = client.post(f"/api/v1/alerts/{alert['id']}/resolve", headers=headers,
                           json={"resolution": "legitimate"})
        assert resp.status_code == 409

    def test_assign_alert(self, client, headers, default_rules):
        alert = self._create_alert(client, headers, default_rules)
        resp = client.post(f"/api/v1/alerts/{alert['id']}/assign", headers=headers, json={
            "assigned_to": "analyst@bank.com"
        })
        data = json.loads(resp.data)["data"]
        assert data["assigned_to"] == "analyst@bank.com"
        assert data["status"] == "investigating"


# =============================================================================
# Stats & Filters
# =============================================================================

class TestStatsAndFilters:
    def test_stats(self, client, headers, default_rules):
        screen(client, headers, amount="1000")
        screen(client, headers, amount="3000000")
        screen(client, headers, amount="5000")

        resp = client.get("/api/v1/stats", headers=headers)
        data = json.loads(resp.data)["data"]
        assert data["total_screened"] == 3
        assert data["total_flagged"] >= 1

    def test_filter_flagged_transactions(self, client, headers, default_rules):
        screen(client, headers, amount="1000")
        screen(client, headers, amount="3000000")

        resp = client.get("/api/v1/transactions?flagged=true", headers=headers)
        data = json.loads(resp.data)["data"]
        assert all(t["flagged"] for t in data)

    def test_filter_by_risk_level(self, client, headers, default_rules):
        screen(client, headers, amount="1000")
        screen(client, headers, amount="3000000")

        resp = client.get("/api/v1/transactions?risk_level=low", headers=headers)
        data = json.loads(resp.data)["data"]
        assert all(t["risk_level"] == "low" for t in data)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
