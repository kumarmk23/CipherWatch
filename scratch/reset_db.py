import sqlite3
import os

db_path = 'backend/instance/cipherwatch.db'
if os.path.exists(db_path):
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    cursor.execute("UPDATE log_files SET status='error' WHERE status='processing'")
    print(f"Updated {cursor.rowcount} rows.")
    conn.commit()
    conn.close()
else:
    print("Database not found.")
