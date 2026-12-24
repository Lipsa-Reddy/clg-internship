import sqlite3
import os


class AgentDatabase:

    def __init__(self, db_path="data/database/agents.db"):

        os.makedirs(os.path.dirname(db_path), exist_ok=True)

        self.db_path = db_path
        self.create_table()

    def get_connection(self):
        return sqlite3.connect(self.db_path)

    def create_table(self):

        with self.get_connection() as conn:

            conn.execute("""
                CREATE TABLE IF NOT EXISTS trusted_agents (
                    agent_id TEXT PRIMARY KEY,
                    public_key TEXT NOT NULL,
                    status TEXT DEFAULT 'ACTIVE',
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)

    def register_agent(self, agent_id, public_key):

        with self.get_connection() as conn:

            conn.execute("""
                INSERT INTO trusted_agents (agent_id, public_key)
                VALUES (?, ?)
                ON CONFLICT(agent_id)
                DO UPDATE SET
                    public_key = excluded.public_key,
                    status = 'ACTIVE'
            """, (agent_id, public_key))

        return True

    def get_agent(self, agent_id):

        with self.get_connection() as conn:

            cursor = conn.execute("""
                SELECT public_key, status
                FROM trusted_agents
                WHERE agent_id = ?
            """, (agent_id,))

            row = cursor.fetchone()

        if row and row[1] == "ACTIVE":
            return row[0]

        return None


    def list_agents(self):

        with self.get_connection() as conn:

            cursor = conn.execute("""
                SELECT agent_id, status, created_at
                FROM trusted_agents
                ORDER BY agent_id
            """)

            rows = cursor.fetchall()

        return [
            {
                "agent_id": row[0],
                "status": row[1],
                "created_at": row[2]
            }
            for row in rows
        ]
