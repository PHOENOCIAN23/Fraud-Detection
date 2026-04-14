# Fraud Detection System

A rule-based transaction fraud detection service with configurable thresholds, risk scoring, real-time screening, and alert management. Built for digital banking environments.

## Features

- **Configurable Rules Engine** — Create, update, and toggle fraud detection rules
- **Real-Time Screening** — Score transactions against all active rules instantly
- **Risk Levels** — Low / Medium / High / Critical with automatic recommendations (ALLOW / REVIEW / BLOCK)
- **Alert Management** — Auto-generated alerts for flagged transactions with assignment and resolution workflow
- **Idempotent Screening** — Safe to retry; duplicate external_ids return existing results
- **Rule Types** — Amount thresholds, high-risk countries, rapid transactions, round amounts, new destinations, off-hours activity
- **Dashboard Stats** — Flag rates, risk distribution, open alerts count

## Quick Start

```bash
git clone https://github.com/yourusername/fraud-detection-system.git
cd fraud-detection-system
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt
python app.py        # Runs on :5003
pytest test_app.py -v
```

## API Reference

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/v1/rules` | Create fraud rule |
| `GET` | `/api/v1/rules` | List all rules |
| `PUT` | `/api/v1/rules/:id` | Update rule |
| `POST` | `/api/v1/screen` | Screen a transaction |
| `GET` | `/api/v1/transactions` | List screened transactions |
| `GET` | `/api/v1/alerts` | List fraud alerts |
| `GET` | `/api/v1/alerts/:id` | Get alert with transaction |
| `POST` | `/api/v1/alerts/:id/resolve` | Resolve alert (fraud/legitimate/dismissed) |
| `POST` | `/api/v1/alerts/:id/assign` | Assign alert to analyst |
| `GET` | `/api/v1/stats` | Dashboard statistics |

## Design Decisions

- **Additive scoring**: Each rule contributes points to a total risk score. This makes the system transparent and tunable — analysts can see exactly which rules fired and adjust thresholds.
- **Separation of screening and alerting**: Not every flagged transaction needs human review. The score threshold for flagging (50) vs blocking (80) can be adjusted independently.
- **Idempotent screening**: Financial systems must handle retries gracefully. Re-screening the same `external_id` returns the cached result.

## License

MIT
