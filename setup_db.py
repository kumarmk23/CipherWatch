from backend.app import create_app
from backend.models import db, User

app = create_app()
with app.app_context():
    db.create_all()
    if not User.query.filter_by(username='admin').first():
        u = User(username='admin', email='admin@cipherwatch.local', role='admin')
        u.set_password('admin123')
        db.session.add(u)
        db.session.commit()
        print("Database initialized with default admin:admin123 user.")
    else:
        print("Database already initialized.")
