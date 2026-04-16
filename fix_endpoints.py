"""
One-time migration script: re-parses every threat's raw_log_line and updates
the target_endpoint in the database using the fixed Zeek parser.
Run once: python fix_endpoints.py
"""
import sys
sys.path.insert(0, '.')

from backend.app import create_app
from backend.models import db, Threat
from backend.parser import _parse_zeek_line, ZEEK_EPOCH_RE

app = create_app()

with app.app_context():
    threats = Threat.query.all()
    total = len(threats)
    updated = 0
    skipped = 0

    print(f"Found {total} threats to check...")

    for threat in threats:
        raw = threat.raw_log_line or ''
        if not raw:
            skipped += 1
            continue

        # Only re-parse Zeek-format lines (start with epoch timestamp)
        if not ZEEK_EPOCH_RE.match(raw.strip()):
            skipped += 1
            continue

        parsed = _parse_zeek_line(raw.strip())
        new_endpoint = parsed.get('endpoint', '')

        if new_endpoint and new_endpoint != threat.target_endpoint:
            threat.target_endpoint = new_endpoint
            updated += 1

    db.session.commit()
    print(f"Done. Updated: {updated} | Skipped (non-Zeek or no change): {skipped}")
    print(f"Total threats processed: {total}")
