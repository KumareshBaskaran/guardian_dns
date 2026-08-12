import socketserver
import sqlite3
from dnslib import DNSRecord, RR, A

# --- CONFIGURATION ---
DATABASE_FILE = "dns_queries.db"
# The real DNS server we will forward legitimate requests to
UPSTREAM_DNS_SERVER = "8.8.8.8"

# --- NEW: BLOCKLIST ---
# In a real product, this would be loaded from a file or a threat intelligence feed.
# For now, it's a simple set for easy testing.
BLOCKLIST = {
    "doubleclick.net",      # Common ad tracker
    "track.adform.net",     # Ad tracker
    "analytics.google.com", # Can be blocked if you want to block tracking
    "malware-test-site.com" # A fake malicious site for testing
}

# --- NEW: Function to check the blocklist ---
def is_blocked(domain):
    """
    Checks if a domain or any of its parent domains are in the blocklist.
    Example: if 'google.com' is blocked, 'ads.google.com' will also be blocked.
    """
    # Normalize to lowercase to make matching case-insensitive
    domain = domain.lower()
    
    # Split the domain into parts (e.g., "sub.example.com" -> ["sub", "example", "com"])
    parts = domain.split('.')
    
    # Check from the most specific to the least specific part
    # e.g., check "sub.example.com", then "example.com", then "com"
    for i in range(len(parts)):
        subdomain = ".".join(parts[i:])
        if subdomain in BLOCKLIST:
            return True
    return False

# --- NEW: Function to log queries to the database ---
def log_query(user_ip, domain, blocked):
    """Logs the details of the DNS query to our SQLite database."""
    try:
        # Use 'with' statement for safe connection handling
        with sqlite3.connect(DATABASE_FILE) as conn:
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO queries (user_ip, domain, is_blocked) VALUES (?, ?, ?)",
                (user_ip, domain, blocked)
            )
            # The 'with' statement automatically commits the transaction
    except sqlite3.Error as e:
        print(f"[!] Database error: {e}")


class DNSHandler(socketserver.BaseRequestHandler):
    """
    The handler for incoming DNS requests. Now with intelligence!
    """
    def handle(self):
        data, sock = self.request
        user_ip = self.client_address[0]
        
        try:
            request = DNSRecord.parse(data)
            # Get the domain name being queried (and remove the trailing dot)
            qname = str(request.q.qname).rstrip('.')
            
            # --- MODIFIED: Intelligence Logic ---
            
            # 1. Check if the domain is on our blocklist
            if is_blocked(qname):
                print(f"[BLOCK] Blocked query from {user_ip} for: {qname}")
                
                # 2. Log the blocked query to the database
                log_query(user_ip, qname, True)
                
                # 3. Craft a fake response. We tell the client that the domain's
                # IP address is 0.0.0.0, which is a non-routable address (a dead end).
                reply = request.reply()
                reply.add_answer(RR(qname, rdata=A("0.0.0.0"), ttl=60))
                sock.sendto(reply.pack(), self.client_address)
                return

            # --- If not blocked, proceed as normal ---
            print(f"[ALLOW] Allowed query from {user_ip} for: {qname}")
            
            # 4. Log the allowed query to the database
            log_query(user_ip, qname, False)
            
            # 5. Forward to the real DNS server and return the response
            response_data = request.send(UPSTREAM_DNS_SERVER)
            sock.sendto(response_data, self.client_address)

        except Exception as e:
            print(f"Error handling request from {user_ip}: {e}")


if __name__ == "__main__":
    print("--- GuardianDNS: Starting Intelligent DNS Server (DEV MODE) ---")
    HOST, PORT = "0.0.0.0", 53530 # Using our test port
    
    try:
        server = socketserver.ThreadingUDPServer((HOST, PORT), DNSHandler)
        print(f"[*] DNS server listening on {HOST}:{PORT}")
        server.serve_forever()
    except Exception as e:
        print(f"\n[!] An error occurred: {e}")
