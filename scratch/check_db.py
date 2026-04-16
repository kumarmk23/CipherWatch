import sqlite3
import os

db_path = 'backend/instance/database.db'
if not os.path.exists(db_path):
    print(f"Database not found at {db_path}")
else:
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    
    print("--- Log Files ---")
    cursor.execute("SELECT id, original_name, status, total_lines, parsed_lines FROM log_files")
    for row in cursor.fetchall():
        print(row)
        
    print("\n--- Threats Count ---")
    cursor.execute("SELECT COUNT(*) FROM threats")
    print(f"Total threats: {cursor.fetchone()[0]}")
    
    print("\n--- Last 5 Threats ---")
    cursor.execute("SELECT id, log_file_id, threat_type, source_ip FROM threats ORDER BY id DESC LIMIT 5")
    for row in cursor.fetchall():
        print(row)
        
    conn.close()
