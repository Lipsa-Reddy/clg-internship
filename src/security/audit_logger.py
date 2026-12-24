import sqlite3
import json
import os


class SecurityAuditLogger:

    def __init__(self, db_path="data/database/agents.db"):
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        self.db_path = db_path
        self.create_table()

    def create_table(self):
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS security_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    agent_id TEXT,
                    event_type TEXT NOT NULL,
                    status TEXT NOT NULL,
                    details TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)

    def log_event(self, agent_id, event_type, status, details=None):
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                INSERT INTO security_logs
                (agent_id, event_type, status, details)
                VALUES (?, ?, ?, ?)
            """, (
                agent_id,
                event_type,
                status,
                json.dumps(details or {})
            ))

        return True

    def get_recent_logs(self, limit=20):
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.execute("""
                SELECT * FROM security_logs
                ORDER BY id DESC
                LIMIT ?
            """, (limit,))

            return cursor.fetchall()
