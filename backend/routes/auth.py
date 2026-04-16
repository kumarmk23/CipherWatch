from flask import Blueprint, request, jsonify
from flask_login import login_user, logout_user, login_required, current_user
from backend.models import db, User

auth_bp = Blueprint('auth', __name__)

@auth_bp.route('/register', methods=['POST'])
def register():
    data = request.get_json()
    if not data or not data.get('username') or not data.get('password') or not data.get('email'):
        return jsonify({"success": False, "data": {}, "message": "Missing fields", "error": "Bad Request"}), 400
        
    if User.query.filter_by(username=data['username']).first() or User.query.filter_by(email=data['email']).first():
        return jsonify({"success": False, "data": {}, "message": "User already exists", "error": "Conflict"}), 409
        
    user = User(username=data['username'], email=data['email'])
    user.set_password(data['password'])
    db.session.add(user)
    db.session.commit()
    
    return jsonify({
        "success": True, 
        "data": {"id": user.id, "username": user.username}, 
        "message": "User registered successfully", 
        "error": None
    })

@auth_bp.route('/login', methods=['POST'])
def login():
    data = request.get_json()
    if not data or not data.get('username') or not data.get('password'):
        return jsonify({"success": False, "data": {}, "message": "Missing fields", "error": "Bad Request"}), 400
        
    user = User.query.filter_by(username=data['username']).first()
    if user and user.check_password(data['password']):
        login_user(user)
        return jsonify({
            "success": True, 
            "data": {"id": user.id, "username": user.username, "role": user.role}, 
            "message": "Logged in successfully", 
            "error": None
        })
        
    return jsonify({"success": False, "data": {}, "message": "Invalid username or password", "error": "Unauthorized"}), 401

@auth_bp.route('/logout', methods=['POST'])
@login_required
def logout():
    logout_user()
    return jsonify({"success": True, "data": {}, "message": "Logged out successfully", "error": None})

@auth_bp.route('/me', methods=['GET'])
@login_required
def me():
    return jsonify({
        "success": True,
        "data": {
            "id": current_user.id, 
            "username": current_user.username, 
            "email": current_user.email, 
            "role": current_user.role
        },
        "message": "Current user retrieved",
        "error": None
    })
