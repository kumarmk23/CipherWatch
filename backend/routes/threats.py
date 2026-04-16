from flask import Blueprint, request, jsonify
from flask_login import login_required
from backend.models import db, Threat

threats_bp = Blueprint('threats', __name__)

@threats_bp.route('', methods=['GET'])
@login_required
def list_threats():
    page = request.args.get('page', 1, type=int)
    severity = request.args.get('severity')
    threat_type = request.args.get('type')
    ip = request.args.get('ip')
    log_file_id = request.args.get('log_file_id', type=int)

    query = Threat.query
    if severity:
        query = query.filter_by(severity=severity)
    if threat_type:
        query = query.filter_by(threat_type=threat_type)
    if ip:
        query = query.filter_by(source_ip=ip)
    if log_file_id:
        query = query.filter_by(log_file_id=log_file_id)

    pagination = query.order_by(Threat.timestamp.desc()).paginate(page=page, per_page=20, error_out=False)
    
    data = []
    for t in pagination.items:
        data.append({
            "id": t.id,
            "threat_type": t.threat_type,
            "severity": t.severity,
            "source_ip": t.source_ip,
            "target_endpoint": t.target_endpoint,
            "timestamp": t.timestamp.isoformat() + "Z" if t.timestamp else None,
            "reviewed": t.reviewed,
            "is_false_positive": t.is_false_positive
        })
        
    return jsonify({
        "success": True, 
        "data": {
            "threats": data,
            "total": pagination.total,
            "pages": pagination.pages,
            "current_page": page
        }, 
        "message": "Threats retrieved", 
        "error": None
    })

@threats_bp.route('/<int:id>', methods=['GET'])
@login_required
def get_threat(id):
    t = db.session.get(Threat, id)
    if not t:
        return jsonify({"success": False, "data": {}, "message": "Threat not found", "error": "Not Found"}), 404
        
    return jsonify({
        "success": True, 
        "data": {
            "id": t.id,
            "threat_type": t.threat_type,
            "severity": t.severity,
            "source_ip": t.source_ip,
            "target_endpoint": t.target_endpoint,
            "timestamp": t.timestamp.isoformat() + "Z" if t.timestamp else None,
            "raw_log_line": t.raw_log_line,
            "description": t.description,
            "reviewed": t.reviewed,
            "is_false_positive": t.is_false_positive
        }, 
        "message": "Threat retrieved", 
        "error": None
    })

@threats_bp.route('/<int:id>/review', methods=['PATCH'])
@login_required
def review_threat(id):
    t = db.session.get(Threat, id)
    if not t:
        return jsonify({"success": False, "data": {}, "message": "Threat not found", "error": "Not Found"}), 404
        
    t.reviewed = True
    db.session.commit()
    return jsonify({"success": True, "data": {"id": t.id, "reviewed": t.reviewed}, "message": "Threat marked as reviewed", "error": None})

@threats_bp.route('/<int:id>/false-positive', methods=['PATCH'])
@login_required
def flag_false_positive(id):
    t = db.session.get(Threat, id)
    if not t:
        return jsonify({"success": False, "data": {}, "message": "Threat not found", "error": "Not Found"}), 404
        
    t.is_false_positive = True
    t.reviewed = True
    db.session.commit()
    return jsonify({"success": True, "data": {"id": t.id, "is_false_positive": True}, "message": "Threat marked as false positive", "error": None})

@threats_bp.route('/export', methods=['GET'])
@login_required
def export_threats():
    import csv
    import io
    from flask import Response

    severity = request.args.get('severity')
    query = Threat.query
    if severity:
        query = query.filter_by(severity=severity)

    threats = query.order_by(Threat.timestamp.desc()).all()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['ID', 'Severity', 'Type', 'Source_IP', 'Target_Endpoint',
                     'Timestamp', 'Reviewed', 'Is_False_Positive', 'Description'])
    for t in threats:
        writer.writerow([
            t.id, t.severity, t.threat_type, t.source_ip or '',
            t.target_endpoint or '',
            (t.timestamp.isoformat() + 'Z') if t.timestamp else '',
            t.reviewed, t.is_false_positive,
            (t.description or '').replace('\n', ' ')
        ])

    csv_bytes = output.getvalue().encode('utf-8')
    return Response(
        csv_bytes,
        mimetype='text/csv',
        headers={
            'Content-Disposition': f'attachment; filename=cipherwatch_threats_{int(__import__("time").time())}.csv',
            'Content-Length': str(len(csv_bytes))
        }
    )

