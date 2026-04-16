import os
import uuid
import threading
import time
from flask import Blueprint, request, jsonify, current_app
from flask_login import login_required, current_user
from werkzeug.utils import secure_filename

from backend.models import db, LogFile, Threat, IPReputation
from backend.parser import process_file_chunked, get_file_lines
from backend.utils.task_manager import task_manager

logs_bp = Blueprint('logs', __name__)

ALLOWED_EXTENSIONS = {'log', 'txt', 'gz', 'zip'}

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

@logs_bp.route('/upload', methods=['POST'])
@login_required
def upload_log():
    try:
        if 'file' not in request.files:
            return jsonify({"success": False, "data": {}, "message": "No file part", "error": "Bad Request"}), 400
            
        file = request.files['file']
        if file.filename == '':
            return jsonify({"success": False, "data": {}, "message": "No selected file", "error": "Bad Request"}), 400
            
        if not allowed_file(file.filename):
            return jsonify({"success": False, "data": {}, "message": "Invalid file extension", "error": "Bad Request"}), 400
            
        log_type = request.form.get('log_type', 'apache')
            
        original_name = secure_filename(file.filename)
        if '..' in original_name or original_name.startswith('/'):
            return jsonify({"success": False, "data": {}, "message": "Invalid filename", "error": "Bad Request"}), 400
            
        ext = original_name.rsplit('.', 1)[1].lower()
        new_filename = f"{uuid.uuid4().hex}.{ext}"
        
        os.makedirs(current_app.config['UPLOAD_FOLDER'], exist_ok=True)
        save_path = os.path.join(current_app.config['UPLOAD_FOLDER'], new_filename)
        
        file.save(save_path)
        
        log_file = LogFile(
            filename=new_filename,
            original_name=original_name,
            uploaded_by=current_user.id,
            file_size=os.path.getsize(save_path),
            log_type=log_type,
            status='processing'
        )
        db.session.add(log_file)
        db.session.commit()
        
        # Start processing in a background thread
        app = current_app._get_current_object()
        
        def run_parser(flask_app, file_path, file_id, l_type):
            with flask_app.app_context():
                process_file_chunked(file_path, file_id, l_type)
                
        thread = threading.Thread(target=run_parser, args=(app, save_path, log_file.id, log_type))
        thread.daemon = True
        thread.start()
        
        return jsonify({
            "success": True, 
            "data": {"id": log_file.id, "filename": original_name, "status": "processing"},
            "message": "File uploaded and processing started",
            "error": None
        })
    except Exception as e:
        return jsonify({"success": False, "data": {}, "message": str(e), "error": "Upload Error"}), 500

@logs_bp.route('', methods=['GET'])
@login_required
def list_logs():
    logs = LogFile.query.order_by(LogFile.uploaded_at.desc()).all()
    data = []
    for l in logs:
        data.append({
            "id": l.id,
            "original_name": l.original_name,
            "uploaded_at": l.uploaded_at.isoformat() + "Z",
            "file_size": l.file_size,
            "log_type": l.log_type,
            "status": l.status,
            "total_lines": l.total_lines,
            "parsed_lines": l.parsed_lines
        })
    return jsonify({"success": True, "data": data, "message": "Logs retrieved", "error": None})

@logs_bp.route('/<int:id>', methods=['GET'])
@login_required
def get_log(id):
    l = db.session.get(LogFile, id)
    if not l:
        return jsonify({"success": False, "data": {}, "message": "Log not found", "error": "Not Found"}), 404
        
    return jsonify({
        "success": True, 
        "data": {
            "id": l.id,
            "original_name": l.original_name,
            "uploaded_at": l.uploaded_at.isoformat() + "Z",
            "file_size": l.file_size,
            "log_type": l.log_type,
            "status": l.status,
            "total_lines": l.total_lines
        },
        "message": "Log details retrieved",
        "error": None
    })

@logs_bp.route('/<int:id>', methods=['DELETE'])
@login_required
def delete_log(id):
    l = db.session.get(LogFile, id)
    if not l:
        return jsonify({"success": False, "data": {}, "message": "Log not found", "error": "Not Found"}), 404
        
    try:
        # 1. Signal background task to stop (and close file handle)
        task_manager.cancel_task(id)
        
        # 2. Synchronize IP reputations before deleting threats
        from sqlalchemy import func
        affected_ips = db.session.query(Threat.source_ip, func.count(Threat.id)).filter_by(log_file_id=l.id).group_by(Threat.source_ip).all()
        
        for ip, count in affected_ips:
            if ip:
                rep = IPReputation.query.filter_by(ip_address=ip).first()
                if rep:
                    rep.threat_count = max(0, (rep.threat_count or 0) - count)
                    if rep.threat_count == 0:
                        db.session.delete(rep) # Clear IPs that no longer have threats
        
        # 3. Cleanup Database
        Threat.query.filter_by(log_file_id=l.id).delete()
        file_path = os.path.join(current_app.config['UPLOAD_FOLDER'], l.filename)
        
        # 3. Physical File Deletion with RETRIES (for Windows file locking)
        deleted = False
        if os.path.exists(file_path):
            for i in range(5): # Up to 5 retries
                try:
                    os.remove(file_path)
                    deleted = True
                    break
                except OSError as e:
                    if e.errno == 13 or e.errno == 32: # Permission denied or Used by another process
                        time.sleep(0.3) # Wait for thread to exit
                    else:
                        raise e
        else:
            deleted = True # Already gone
            
        if not deleted:
            return jsonify({"success": False, "data": {}, "message": "File is currently locked. Retry in a moment.", "error": "Lock Error"}), 423

        db.session.delete(l)
        db.session.commit()
        return jsonify({"success": True, "data": {}, "message": "Log file deleted", "error": None})
    except Exception as e:
        db.session.rollback()
        return jsonify({"success": False, "data": {}, "message": str(e), "error": "Delete Error"}), 500

@logs_bp.route('/<int:id>/raw', methods=['GET'])
@login_required
def get_raw_log(id):
    l = db.session.get(LogFile, id)
    if not l:
        return jsonify({"success": False, "data": {}, "message": "Log not found", "error": "Not Found"}), 404
        
    page = request.args.get('page', 1, type=int)
    per_page = 100
    
    file_path = os.path.join(current_app.config['UPLOAD_FOLDER'], l.filename)
    if not os.path.exists(file_path):
        return jsonify({"success": False, "data": {}, "message": "File missing on disk", "error": "Not Found"}), 404
        
    lines = []
    try:
        for i, line in enumerate(get_file_lines(file_path, l.original_name)):
            if i >= (page - 1) * per_page and i < page * per_page:
                lines.append(line.strip())
            if i >= page * per_page:
                break
    except Exception as e:
        return jsonify({"success": False, "data": {}, "message": str(e), "error": "Read Error"}), 500
        
    return jsonify({
        "success": True,
        "data": {"lines": lines, "page": page, "per_page": per_page},
        "message": "Raw log lines retrieved",
        "error": None
    })
