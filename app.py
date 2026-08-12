# app.py
import sqlite3
from flask import Flask, render_template

# --- CONFIGURATION ---
DATABASE_FILE = "dns_queries.db"

# Create the Flask application object
app = Flask(__name__)

def get_db_connection():
    """Creates a connection to the SQLite database."""
    conn = sqlite3.connect(DATABASE_FILE)
    # This is a cool feature that allows you to access columns by name
    conn.row_factory = sqlite3.Row
    return conn

@app.route('/')
def dashboard():
    """The main route that queries the database and renders the dashboard."""
    print("[*] Dashboard page requested. Querying database...")
    
    conn = get_db_connection()
    # Query the database for the 100 most recent DNS queries, newest first.
    query_log = conn.execute("SELECT * FROM queries ORDER BY timestamp DESC LIMIT 100").fetchall()
    conn.close()
    
    print(f"[+] Found {len(query_log)} records. Rendering template.")
    
    # The 'render_template' function looks for a file in the 'templates' folder.
    # We pass the list of log entries to the HTML file.
    return render_template('index.html', log_entries=query_log)

if __name__ == "__main__":
    print("[*] Starting GuardianDNS Dashboard. Open your browser to http://127.0.0.1:5000")
    # debug=True is helpful for development as it automatically reloads the server on code changes.
    app.run(host='0.0.0.0', port=5000, debug=True)