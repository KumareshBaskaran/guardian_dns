# test_client.py
import socket
from dnslib import DNSRecord, DNSQuestion

SERVER_IP = "127.0.0.1"
SERVER_PORT = 53530
DOMAIN_TO_QUERY = "doubleclick.net"

print(f"[*] Preparing to send DNS query for '{DOMAIN_TO_QUERY}' to {SERVER_IP}:{SERVER_PORT}")

try:
    q = DNSRecord(q=DNSQuestion(DOMAIN_TO_QUERY))
    query_data = q.pack()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(5)
    
    print("[*] Sending query...")
    sock.sendto(query_data, (SERVER_IP, SERVER_PORT))
    
    print("[*] Waiting for response...")
    response_data, addr = sock.recvfrom(1024)
    
    response = DNSRecord.parse(response_data)
    
    print("\n[+] SUCCESS: Received response from server!")
    print("--- Response ---")
    print(response)
    print("----------------")

except socket.timeout:
    print("\n[!] FAILURE: Connection timed out. The server did not respond.")
except Exception as e:
    print(f"\n[!] An error occurred: {e}")
finally:
    if 'sock' in locals():
        sock.close()