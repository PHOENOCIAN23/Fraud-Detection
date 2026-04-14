"""
Fraud Detection System
=======================
A rule-based transaction fraud detection service with configurable
thresholds, risk scoring, real-time screening, and alert management.

Demonstrates: domain awareness of financial fraud patterns,
event-driven design, and configurable business rules.
"""

from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy
from functools import wraps
from datetime import datetime, timezone, timedelta
from decimal import Decimal, ROUND_HALF_UP
from enum import Enum
import uuid
import hmac
import os
import json

app = Flask(__name__)
app.config["SQLALCHEMY_DATABASE_URI"] = os.getenv("DATABASE_URL", "sqlite:///fraud.db")
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["API_KEY"] = os.getenv("API_KEY", "dev-api-key-change-in-production")

db = SQLAlchemy(app)


# =============================================================================
# Models
# =============================================================================

class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AlertStatus(str, Enum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    RESOLVED_FRAUD = "resolved_fraud"
    RESOLVED_LEGITIMATE = "resolved_legitimate"
    DISMISSED = "dismissed"


class Transaction(db.Model):
    """Incoming transaction to be screened."""
    __tablename__ = "transactions"

    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    external_id = db.Column(db.String(100), unique=True, nullable=False, index=True)
    account_id = db.Column(db.String(50), nullable=False, index=True)
    amount_cents = db.Column(db.BigInteger, nullable=False)
    currency = db.Column(db.String(3), default="NGN")
    transaction_type = db.Column(db.String(20), nullable=False)  # transfer, withdrawal, deposit
    destination = db.Column(db.String(100), nullable=True)
    country_code = db.Column(db.String(2), nullable=True)
    channel = db.Column(db.String(20), default="api")  # api, mobile, web, atm
    risk_score = db.Column(db.Integer, default=0)
    risk_level = db.Column(db.String(10), default=RiskLevel.LOW)
    flagged = db.Column(db.Boolean, default=False)
    rules_triggered = db.Column(db.Text, default="[]")
    screened_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    @property
    def amount(self):
        return (Decimal(self.amount_cents) / Decimal(100)).quantize(Decimal("0.01"))

    @property
    def triggered_rules(self):
        try:
            return json.loads(self.rules_triggered or "[]")
        except (json.JSONDecodeError, TypeError):
            return []

    def to_dict(self):
        return {
            "id": self.id,
            "external_id": self.external_id,
            "account_id": self.account_id,
            "amount": str(self.amount),
            "currency": self.currency,
            "transaction_type": self.transaction_type,
            "destination": self.destination,
            "country_code": self.country_code,
            "channel": self.channel,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "flagged": self.flagged,
            "rules_triggered": self.triggered_rules,
            "screened_at": self.screened_at.isoformat() if self.screened_at else None,
            "created_at": self.created_at.isoformat(),
        }


class Alert(db.Model):
    """Fraud alert generated when a transaction is flagged."""
    __tablename__ = "alerts"

    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    transaction_id = db.Column(db.String(36), db.ForeignKey("transactions.id"), nullable=False)
    risk_score = db.Column(db.Integer, nullable=False)
    risk_level = db.Column(db.String(10), nullable=False)
    rules_triggered = db.Column(db.Text, nullable=False)
    status = db.Column(db.String(30), default=AlertStatus.OPEN)
    assigned_to = db.Column(db.String(100), nullable=True)
    resolution_notes = db.Column(db.Text, nullable=True)
    resolved_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    transaction = db.relationship("Transaction", backref="alerts")

    def to_dict(self):
        try:
            rules = json.loads(self.rules_triggered)
        except (json.JSONDecodeError, TypeError):
            rules = []
        return {
            "id": self.id,
            "transaction_id": self.transaction_id,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "rules_triggered": rules,
            "status": self.status,
            "assigned_to": self.assigned_to,
            "resolution_notes": self.resolution_notes,
            "resolved_at": self.resolved_at.isoformat() if self.resolved_at else None,
            "created_at": self.created_at.isoformat(),
        }


class FraudRule(db.Model):
    """Configurable fraud detection rules."""
    __tablename__ = "fraud_rules"

    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name = db.Column(db.String(100), unique=True, nullable=False)
    description = db.Column(db.String(500), default="")
    rule_type = db.Column(db.String(30), nullable=False)
    threshold_value = db.Column(db.String(50), nullable=False)
    score_impact = db.Column(db.Integer, nullable=False, default=10)
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    def to_dict(self):
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "rule_type": self.rule_type,
            "threshold_value": self.threshold_value,
            "score_impact": self.score_impact,
            "is_active": self.is_active,
        }


# =============================================================================
# Fraud Detection Engine
# =============================================================================

class FraudEngine:
    """Evaluates transactions against configurable rules and returns a risk assessment."""

    # High-risk countries (simplified for demo)
    HIGH_RISK_COUNTRIES = {"KP", "IR", "SY", "CU", "VE"}

    @staticmethod
    def screen_transaction(txn_data, rules):
        """
        Screen a transaction against all active rules.
        Returns (risk_score, risk_level, triggered_rules, flagged).
        """
        score = 0
        triggered = []

        for rule in rules:
            if not rule.is_active:
                continue

            hit = False

            if rule.rule_type == "amount_threshold":
                threshold_cents = int(Decimal(rule.threshold_value) * 100)
                if txn_data["amount_cents"] >= threshold_cents:
                    hit = True

            elif rule.rule_type == "high_risk_country":
                if (txn_data.get("country_code") or "").upper() in FraudEngine.HIGH_RISK_COUNTRIES:
                    hit = True

            elif rule.rule_type == "rapid_transactions":
                threshold_count = int(rule.threshold_value)
                recent = Transaction.query.filter(
                    Transaction.account_id == txn_data["account_id"],
                    Transaction.created_at >= datetime.now(timezone.utc) - timedelta(hours=1),
                ).count()
                if recent >= threshold_count:
                    hit = True

            elif rule.rule_type == "round_amount":
                amount = txn_data["amount_cents"]
                if amount >= 100000 and amount % 100000 == 0:  # round thousands
                    hit = True

            elif rule.rule_type == "new_destination":
                if txn_data.get("destination"):
                    prev = Transaction.query.filter(
                        Transaction.account_id == txn_data["account_id"],
                        Transaction.destination == txn_data["destination"],
                        Transaction.created_at < datetime.now(timezone.utc),
                    ).count()
                    if prev == 0:
                        hit = True

            elif rule.rule_type == "off_hours":
                hour = datetime.now(timezone.utc).hour
                if hour < 6 or hour >= 23:
                    hit = True

            if hit:
                score += rule.score_impact
                triggered.append({
                    "rule_id": rule.id,
                    "rule_name": rule.name,
                    "score_impact": rule.score_impact,
                })

        # Determine risk level
        if score >= 80:
            risk_level = RiskLevel.CRITICAL
        elif score >= 50:
            risk_level = RiskLevel.HIGH
        elif score >= 25:
            risk_level = RiskLevel.MEDIUM
        else:
            risk_level = RiskLevel.LOW

        flagged = score >= 50  # Flag high and critical

        return score, risk_level, triggered, flagged


# =============================================================================
# Helpers
# =============================================================================

def require_api_key(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        api_key = request.headers.get("X-API-Key")
        if not api_key or not hmac.compare_digest(api_key, app.config["API_KEY"]):
            return jsonify({"error": "Unauthorized"}), 401
        return f(*args, **kwargs)
    return decorated


# =============================================================================
# Routes — Health
# =============================================================================

@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "healthy", "service": "fraud-detection-system", "version": "1.0.0"})


# =============================================================================
# Routes — Rules Management
# =============================================================================

@app.route("/api/v1/rules", methods=["POST"])
@require_api_key
def create_rule():
    """Create a new fraud detection rule."""
    data = request.get_json()
    if not data:
        return jsonify({"error": "Request body required"}), 400

    name = data.get("name", "").strip()
    rule_type = data.get("rule_type", "").strip()
    threshold_value = str(data.get("threshold_value", "")).strip()
    score_impact = data.get("score_impact", 10)

    if not name or not rule_type or not threshold_value:
        return jsonify({"error": "name, rule_type, and threshold_value are required"}), 400

    valid_types = ["amount_threshold", "high_risk_country", "rapid_transactions",
                   "round_amount", "new_destination", "off_hours"]
    if rule_type not in valid_types:
        return jsonify({"error": f"rule_type must be one of: {', '.join(valid_types)}"}), 400

    if FraudRule.query.filter_by(name=name).first():
        return jsonify({"error": f"Rule '{name}' already exists"}), 409

    rule = FraudRule(
        name=name,
        description=data.get("description", ""),
        rule_type=rule_type,
        threshold_value=threshold_value,
        score_impact=int(score_impact),
        is_active=data.get("is_active", True),
    )
    db.session.add(rule)
    db.session.commit()

    return jsonify({"message": "Rule created", "data": rule.to_dict()}), 201


@app.route("/api/v1/rules", methods=["GET"])
@require_api_key
def list_rules():
    """List all fraud rules."""
    rules = FraudRule.query.order_by(FraudRule.created_at).all()
    return jsonify({"data": [r.to_dict() for r in rules]})


@app.route("/api/v1/rules/<rule_id>", methods=["PUT"])
@require_api_key
def update_rule(rule_id):
    """Update a rule (toggle active, change threshold, etc.)."""
    rule = db.session.get(FraudRule, rule_id)
    if not rule:
        return jsonify({"error": "Rule not found"}), 404

    data = request.get_json() or {}

    if "is_active" in data:
        rule.is_active = bool(data["is_active"])
    if "threshold_value" in data:
        rule.threshold_value = str(data["threshold_value"])
    if "score_impact" in data:
        rule.score_impact = int(data["score_impact"])
    if "description" in data:
        rule.description = data["description"]

    db.session.commit()
    return jsonify({"message": "Rule updated", "data": rule.to_dict()})


# =============================================================================
# Routes — Transaction Screening
# =============================================================================

@app.route("/api/v1/screen", methods=["POST"])
@require_api_key
def screen_transaction():
    """
    Screen a transaction for fraud.

    Evaluates against all active rules, calculates risk score,
    and creates an alert if flagged.
    """
    data = request.get_json()
    if not data:
        return jsonify({"error": "Request body required"}), 400

    required = ["external_id", "account_id", "amount", "transaction_type"]
    missing = [f for f in required if not data.get(f)]
    if missing:
        return jsonify({"error": f"Missing required fields: {', '.join(missing)}"}), 400

    # Check duplicate
    if Transaction.query.filter_by(external_id=data["external_id"]).first():
        existing = Transaction.query.filter_by(external_id=data["external_id"]).first()
        return jsonify({"message": "Already screened", "data": existing.to_dict()}), 200

    try:
        amount_cents = int((Decimal(str(data["amount"])) * 100).to_integral_value(rounding=ROUND_HALF_UP))
    except Exception:
        return jsonify({"error": "Invalid amount"}), 400

    if amount_cents <= 0:
        return jsonify({"error": "Amount must be positive"}), 400

    txn_data = {
        "account_id": data["account_id"],
        "amount_cents": amount_cents,
        "transaction_type": data["transaction_type"],
        "destination": data.get("destination"),
        "country_code": data.get("country_code"),
        "channel": data.get("channel", "api"),
    }

    # Run fraud engine
    rules = FraudRule.query.filter_by(is_active=True).all()
    score, risk_level, triggered, flagged = FraudEngine.screen_transaction(txn_data, rules)

    # Persist transaction
    txn = Transaction(
        external_id=data["external_id"],
        account_id=data["account_id"],
        amount_cents=amount_cents,
        currency=data.get("currency", "NGN"),
        transaction_type=data["transaction_type"],
        destination=data.get("destination"),
        country_code=data.get("country_code"),
        channel=data.get("channel", "api"),
        risk_score=score,
        risk_level=risk_level,
        flagged=flagged,
        rules_triggered=json.dumps(triggered),
        screened_at=datetime.now(timezone.utc),
    )
    db.session.add(txn)
    db.session.flush()

    # Create alert if flagged
    alert_data = None
    if flagged:
        alert = Alert(
            transaction_id=txn.id,
            risk_score=score,
            risk_level=risk_level,
            rules_triggered=json.dumps(triggered),
        )
        db.session.add(alert)
        db.session.flush()
        alert_data = alert.to_dict()

    db.session.commit()

    return jsonify({
        "message": "Transaction screened",
        "data": {
            "transaction": txn.to_dict(),
            "alert": alert_data,
            "recommendation": "BLOCK" if risk_level == RiskLevel.CRITICAL else
                              "REVIEW" if flagged else "ALLOW",
        }
    }), 201


@app.route("/api/v1/transactions", methods=["GET"])
@require_api_key
def list_transactions():
    """List screened transactions with filters."""
    page = request.args.get("page", 1, type=int)
    per_page = min(request.args.get("per_page", 20, type=int), 100)
    flagged_only = request.args.get("flagged", "").lower() == "true"
    account_id = request.args.get("account_id")
    risk_level = request.args.get("risk_level")

    query = Transaction.query
    if flagged_only:
        query = query.filter(Transaction.flagged == True)
    if account_id:
        query = query.filter(Transaction.account_id == account_id)
    if risk_level:
        query = query.filter(Transaction.risk_level == risk_level)

    pagination = query.order_by(Transaction.created_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    return jsonify({
        "data": [t.to_dict() for t in pagination.items],
        "meta": {"page": pagination.page, "per_page": pagination.per_page, "total": pagination.total}
    })


# =============================================================================
# Routes — Alert Management
# =============================================================================

@app.route("/api/v1/alerts", methods=["GET"])
@require_api_key
def list_alerts():
    """List fraud alerts with filters."""
    page = request.args.get("page", 1, type=int)
    per_page = min(request.args.get("per_page", 20, type=int), 100)
    status = request.args.get("status")

    query = Alert.query
    if status:
        query = query.filter(Alert.status == status)

    pagination = query.order_by(Alert.created_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    return jsonify({
        "data": [a.to_dict() for a in pagination.items],
        "meta": {"page": pagination.page, "per_page": pagination.per_page, "total": pagination.total}
    })


@app.route("/api/v1/alerts/<alert_id>", methods=["GET"])
@require_api_key
def get_alert(alert_id):
    """Get alert details with transaction info."""
    alert = db.session.get(Alert, alert_id)
    if not alert:
        return jsonify({"error": "Alert not found"}), 404
    result = alert.to_dict()
    result["transaction"] = alert.transaction.to_dict()
    return jsonify({"data": result})


@app.route("/api/v1/alerts/<alert_id>/resolve", methods=["POST"])
@require_api_key
def resolve_alert(alert_id):
    """Resolve a fraud alert."""
    alert = db.session.get(Alert, alert_id)
    if not alert:
        return jsonify({"error": "Alert not found"}), 404

    if alert.status in (AlertStatus.RESOLVED_FRAUD, AlertStatus.RESOLVED_LEGITIMATE, AlertStatus.DISMISSED):
        return jsonify({"error": "Alert is already resolved"}), 409

    data = request.get_json() or {}
    resolution = data.get("resolution", "").lower()

    valid_resolutions = ["fraud", "legitimate", "dismissed"]
    if resolution not in valid_resolutions:
        return jsonify({"error": f"resolution must be one of: {', '.join(valid_resolutions)}"}), 400

    status_map = {
        "fraud": AlertStatus.RESOLVED_FRAUD,
        "legitimate": AlertStatus.RESOLVED_LEGITIMATE,
        "dismissed": AlertStatus.DISMISSED,
    }

    alert.status = status_map[resolution]
    alert.resolution_notes = data.get("notes", "")
    alert.assigned_to = data.get("assigned_to", alert.assigned_to)
    alert.resolved_at = datetime.now(timezone.utc)
    db.session.commit()

    return jsonify({"message": "Alert resolved", "data": alert.to_dict()})


@app.route("/api/v1/alerts/<alert_id>/assign", methods=["POST"])
@require_api_key
def assign_alert(alert_id):
    """Assign an alert to an analyst."""
    alert = db.session.get(Alert, alert_id)
    if not alert:
        return jsonify({"error": "Alert not found"}), 404

    data = request.get_json() or {}
    assigned_to = data.get("assigned_to", "").strip()
    if not assigned_to:
        return jsonify({"error": "assigned_to is required"}), 400

    alert.assigned_to = assigned_to
    if alert.status == AlertStatus.OPEN:
        alert.status = AlertStatus.INVESTIGATING
    db.session.commit()

    return jsonify({"message": "Alert assigned", "data": alert.to_dict()})


# =============================================================================
# Routes — Statistics
# =============================================================================

@app.route("/api/v1/stats", methods=["GET"])
@require_api_key
def get_stats():
    """Get fraud detection statistics."""
    total_screened = Transaction.query.count()
    total_flagged = Transaction.query.filter_by(flagged=True).count()
    total_alerts = Alert.query.count()
    open_alerts = Alert.query.filter_by(status=AlertStatus.OPEN).count()
    confirmed_fraud = Alert.query.filter_by(status=AlertStatus.RESOLVED_FRAUD).count()

    risk_distribution = {}
    for level in RiskLevel:
        risk_distribution[level.value] = Transaction.query.filter_by(risk_level=level).count()

    return jsonify({
        "data": {
            "total_screened": total_screened,
            "total_flagged": total_flagged,
            "flag_rate": f"{(total_flagged / total_screened * 100):.1f}%" if total_screened else "0%",
            "total_alerts": total_alerts,
            "open_alerts": open_alerts,
            "confirmed_fraud": confirmed_fraud,
            "risk_distribution": risk_distribution,
        }
    })


# =============================================================================
# Database Init
# =============================================================================

def init_db():
    with app.app_context():
        db.create_all()


if __name__ == "__main__":
    init_db()
    app.run(debug=True, port=5003)
