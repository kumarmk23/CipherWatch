from flask import Flask, jsonify
from flask_cors import CORS
from flask_login import LoginManager
from werkzeug.exceptions import HTTPException

from backend.config import Config, DevConfig
from backend.models import db, User

login_manager = LoginManager()

def create_app(config_class=DevConfig):
    app = Flask(__name__)
    app.config.from_object(config_class)
    
    # Initialize extensions
    db.init_app(app)
    
    # Restrict CORS to allowed frontend origins as per instructions
    CORS(app, resources={r"/api/*": {"origins": ["http://localhost:3000", "http://127.0.0.1:5500"]}}, supports_credentials=True)
    
    login_manager.init_app(app)
    
    @login_manager.user_loader
    def load_user(user_id):
        return db.session.get(User, int(user_id))
        
    @login_manager.unauthorized_handler
    def unauthorized():
        return jsonify({
            "success": False,
            "data": {},
            "message": "Unauthorized access",
            "error": "unauthorized"
        }), 401

    # Global Error Handling
    @app.errorhandler(Exception)
    def handle_exception(e):
        if isinstance(e, HTTPException):
            return jsonify({
                "success": False, 
                "data": {},
                "message": e.description, 
                "error": e.name
            }), e.code
            
        app.logger.error(f"Server Error: {str(e)}")
        return jsonify({
            "success": False, 
            "data": {},
            "message": "An unexpected error occurred.", 
            "error": "Internal Server Error"
        }), 500

    # Import and register blueprints
    from backend.routes.auth import auth_bp
    from backend.routes.logs import logs_bp
    from backend.routes.threats import threats_bp
    from backend.routes.dashboard import dashboard_bp
    
    app.register_blueprint(auth_bp, url_prefix='/api/auth')
    app.register_blueprint(logs_bp, url_prefix='/api/logs')
    app.register_blueprint(threats_bp, url_prefix='/api/threats')
    app.register_blueprint(dashboard_bp, url_prefix='/api/dashboard')

    # Startup recovery check — Reset any files stuck in 'processing' due to server crash/restart
    with app.app_context():
        try:
            from backend.models import LogFile
            stuck_files = LogFile.query.filter_by(status='processing').all()
            if stuck_files:
                app.logger.info(f"Recovery: Resetting {len(stuck_files)} stuck log files to 'error' status.")
                for lf in stuck_files:
                    lf.status = 'error'
                db.session.commit()
        except Exception as e:
            app.logger.error(f"Startup recovery failed: {str(e)}")

    return app
