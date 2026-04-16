from flask import Blueprint, jsonify
from flask_login import login_required
from sqlalchemy import func
from datetime import datetime, timedelta
from backend.models import db, Threat, LogFile, IPReputation

dashboard_bp = Blueprint('dashboard', __name__)

@dashboard_bp.route('/stats', methods=['GET'])
@login_required
def get_stats():
    total_logs = db.session.query(func.sum(LogFile.total_lines)).scalar() or 0
    total_threats = Threat.query.count()
    critical_threats = Threat.query.filter_by(severity='critical').count()
    flagged_ips = IPReputation.query.filter(IPReputation.threat_count > 0).count()
    
    return jsonify({
        "success": True,
        "data": {
            "total_logs_analyzed": total_logs,
            "total_threats": total_threats,
            "critical_threats": critical_threats,
            "flagged_ips": flagged_ips
        },
        "message": "Dashboard stats retrieved",
        "error": None
    })

@dashboard_bp.route('/by-type', methods=['GET'])
@login_required
def get_by_type():
    results = db.session.query(Threat.threat_type, func.count(Threat.id)).group_by(Threat.threat_type).all()
    data = [{"type": r[0], "count": r[1]} for r in results]
    return jsonify({"success": True, "data": data, "message": "Threat types retrieved", "error": None})

@dashboard_bp.route('/top-ips', methods=['GET'])
@login_required
def get_top_ips():
    results = IPReputation.query.order_by(IPReputation.threat_count.desc()).limit(5).all()
    data = [{"ip": r.ip_address, "count": r.threat_count} for r in results]
    return jsonify({"success": True, "data": data, "message": "Top IPs retrieved", "error": None})

@dashboard_bp.route('/severity-dist', methods=['GET'])
@login_required
def get_severity_dist():
    results = db.session.query(Threat.severity, func.count(Threat.id)).group_by(Threat.severity).all()
    data = {
        "critical": sum(r[1] for r in results if r[0] == 'critical'),
        "high": sum(r[1] for r in results if r[0] == 'high'),
        "medium": sum(r[1] for r in results if r[0] == 'medium'),
        "low": sum(r[1] for r in results if r[0] == 'low')
    }
    return jsonify({"success": True, "data": data, "message": "Severity distribution retrieved", "error": None})

@dashboard_bp.route('/timeline', methods=['GET'])
@login_required
def get_timeline():
    # Group ALL threats by date, ordered chronologically.
    # We do NOT filter by "last 7 days" because uploaded log files may contain
    # historical data (e.g. Zeek captures from 2012) — filtering by wall-clock
    # time would produce zero results and leave the chart blank.
    results = db.session.query(
        func.strftime('%Y-%m-%d', Threat.timestamp).label('date'),
        func.count(Threat.id)
    ).group_by('date').order_by('date').all()

    # Limit to most recent 30 date-buckets so the chart stays readable
    data = [{"date": r[0], "count": r[1]} for r in results][-30:]
    return jsonify({"success": True, "data": data, "message": "Timeline retrieved", "error": None})
