# database.py
import sqlite3

DATABASE_FILE = "dns_queries.db"

def init_db():
    """Creates the database and the 'queries' table if they don't exist."""
    # The 'connect' command will create the file if it's not there.
    conn = sqlite3.connect(DATABASE_FILE)
    cursor = conn.cursor()

    # We define the structure of our logging table.
    # user_ip: The public IP of the household router making the request.
    # domain: The domain name being requested (e.g., www.google.com).
    # is_blocked: A simple flag (True/False) to show if we blocked it.
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS queries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            user_ip TEXT NOT NULL,
            domain TEXT NOT NULL,
            is_blocked BOOLEAN NOT NULL
        )
    """)
    
    conn.commit()
    conn.close()
    print(f"Database '{DATABASE_FILE}' is ready.")

if __name__ == "__main__":
    init_db()