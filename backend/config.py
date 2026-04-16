import os
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = os.path.abspath(os.path.dirname(os.path.dirname(__file__)))
INSTANCE_DIR = os.path.join(BASE_DIR, 'backend', 'instance')
UPLOADS_DIR = os.path.join(BASE_DIR, 'backend', 'uploads')

class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY', 'default-secret-key')
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    UPLOAD_FOLDER = UPLOADS_DIR
    MAX_CONTENT_LENGTH = None  # No upload size limit — chunked parser handles large files safely
    
    # Increase timeout to handle potential locks
    SQLALCHEMY_ENGINE_OPTIONS = {
        "connect_args": {"timeout": 30}
    }
    
    # Ensure database path
    DATABASE_URL = os.environ.get('DATABASE_URL')
    if DATABASE_URL and DATABASE_URL.startswith("sqlite:///"):
        # Fix SQLite URL for SQLAlchemy
        db_path = DATABASE_URL.replace("sqlite:///", "")
        db_abspath = os.path.join(BASE_DIR, "backend", db_path) if not db_path.startswith("backend/") else os.path.join(BASE_DIR, db_path)
        SQLALCHEMY_DATABASE_URI = f"sqlite:///{db_abspath}"
    else:
        SQLALCHEMY_DATABASE_URI = f"sqlite:///{os.path.join(INSTANCE_DIR, 'cipherwatch.db')}"

class DevConfig(Config):
    DEBUG = True

class ProdConfig(Config):
    DEBUG = False
