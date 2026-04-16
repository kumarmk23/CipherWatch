from datetime import datetime, timezone
from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin
from sqlalchemy import event
from sqlalchemy.engine import Engine
import bcrypt

db = SQLAlchemy()

# Enable WAL mode for SQLite to prevent locking issues
@event.listens_for(Engine, "connect")
def set_sqlite_pragma(dbapi_connection, connection_record):
    # Only apply to SQLite connections
    if dbapi_connection.__class__.__module__.startswith("sqlite3"):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA synchronous=NORMAL")
        cursor.close()

def get_utc_now():
    return datetime.now(timezone.utc)

class User(db.Model, UserMixin):
    __tablename__ = 'users'
    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    username = db.Column(db.String(100), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False) # bcrypt hashed
    created_at = db.Column(db.DateTime, default=get_utc_now)
    role = db.Column(db.String(20), default='analyst')

    def set_password(self, pwd):
        hashed = bcrypt.hashpw(pwd.encode('utf-8'), bcrypt.gensalt())
        self.password = hashed.decode('utf-8')

    def check_password(self, pwd):
        return bcrypt.checkpw(pwd.encode('utf-8'), self.password.encode('utf-8'))

class LogFile(db.Model):
    __tablename__ = 'log_files'
    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    filename = db.Column(db.String(255), nullable=False)
    original_name = db.Column(db.String(255), nullable=False)
    uploaded_by = db.Column(db.Integer, db.ForeignKey('users.id'))
    uploaded_at = db.Column(db.DateTime, default=get_utc_now)
    file_size = db.Column(db.Integer)
    log_type = db.Column(db.String(50))
    total_lines = db.Column(db.Integer, default=0)
    parsed_lines = db.Column(db.Integer, default=0)
    status = db.Column(db.String(50), default='pending')

class Threat(db.Model):
    __tablename__ = 'threats'
    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    log_file_id = db.Column(db.Integer, db.ForeignKey('log_files.id'))
    threat_type = db.Column(db.String(100), nullable=False)
    severity = db.Column(db.String(20), nullable=False)
    source_ip = db.Column(db.String(100))
    target_endpoint = db.Column(db.String(255))
    timestamp = db.Column(db.DateTime)
    raw_log_line = db.Column(db.Text)
    description = db.Column(db.Text)
    is_false_positive = db.Column(db.Boolean, default=False)
    reviewed = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=get_utc_now)

class IPReputation(db.Model):
    __tablename__ = 'ip_reputation'
    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    ip_address = db.Column(db.String(100), unique=True, nullable=False)
    threat_count = db.Column(db.Integer, default=0)
    first_seen = db.Column(db.DateTime)
    last_seen = db.Column(db.DateTime)
    country_code = db.Column(db.String(10))
    is_blocked = db.Column(db.Boolean, default=False)
