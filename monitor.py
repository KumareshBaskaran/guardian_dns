import json
import time
from scapy.all import sniff, IP
import threading

# --- CONFIGURATION ---
# The file where we will store the network activity data.
ACTIVITY_LOG_FILE = "activity.json"
# How often to save the data to the file (in seconds).
SAVE_INTERVAL = 60 # Save every 60 seconds

# --- GLOBAL DATA STRUCTURE ---
# This dictionary will hold all our data. It is shared between threads.
# A Lock is used to prevent race conditions when two threads try to access it at once.
network_activity = {}
activity_lock = threading.Lock()

def save_activity():
    """Saves the network_activity dictionary to a JSON file in a thread-safe way."""
    with activity_lock:
        with open(ACTIVITY_LOG_FILE, 'w') as f:
            json.dump(network_activity, f, indent=4)
    print(f"[*] Activity log saved at {time.ctime()}")

def load_activity():
    """Loads network activity data from the JSON file if it exists."""
    global network_activity
    try:
        with open(ACTIVITY_LOG_FILE, 'r') as f:
            network_activity = json.load(f)
            print(f"[+] Loaded existing activity data from {ACTIVITY_LOG_FILE}")
    except FileNotFoundError:
        print("[*] No existing activity file found. Starting fresh.")
    except json.JSONDecodeError:
        print("[!] Could not decode activity file, it might be corrupted. Starting fresh.")

def periodic_save():
    """A simple loop that calls save_activity() every SAVE_INTERVAL seconds."""
    while True:
        time.sleep(SAVE_INTERVAL)
        save_activity()

def process_packet(packet):
    """
    This is the core function called by Scapy for every packet sniffed.
    It extracts IP layer information and logs external connections.
    """
    if IP in packet:
        # Get the source and destination IPs from the packet
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        # --- Connection Logging Logic ---
        # We are only interested in traffic originating from our local network
        # and going to an external, public IP address.
        is_source_local = src_ip.startswith(('192.168.', '10.', '172.16.'))
        # Exclude broadcast and other non-external addresses
        is_dest_external = not dst_ip.startswith(('192.168.', '10.', '172.16.', '224.', '239.')) and dst_ip != '255.255.255.255'

        if is_source_local and is_dest_external:
            # Acquire the lock to safely modify the shared dictionary
            with activity_lock:
                # If we've never seen this local device before, add it.
                if src_ip not in network_activity:
                    network_activity[src_ip] = {}
                
                # If this local device has never talked to this external IP, add it.
                if dst_ip not in network_activity[src_ip]:
                    network_activity[src_ip][dst_ip] = 0
                
                # Increment the counter for this specific connection.
                network_activity[src_ip][dst_ip] += 1

if __name__ == "__main__":
    print("--- Guardian: IoT Network Monitor ---")

    # 1. Load any previously saved activity
    load_activity()

    # 2. Start the periodic saving in a separate, background thread.
    # The 'daemon=True' means this thread will automatically exit when the main script stops.
    save_thread = threading.Thread(target=periodic_save, daemon=True)
    save_thread.start()
    print("[*] Periodic saving thread started.")

    # 3. Start the main packet sniffing process.
    # This is a blocking call, so it will run forever until you stop the script (Ctrl+C).
    print("[*] Starting network sniffer. Press Ctrl+C to stop.")
    try:
        # The 'prn' argument tells Scapy to run our 'process_packet' function for every packet.
        # 'store=False' means Scapy won't keep the packets in memory, which is essential for long-running captures.
        sniff(prn=process_packet, store=False)
    except PermissionError:
        print("\n[!] Permission Error: You need to run this script with administrator/root privileges.")
        print("    On Windows: Open a new terminal as Administrator.")
        print("    On Mac/Linux: Run with 'sudo python monitor.py'.")
    except Exception as e:
        print(f"\n[!] An error occurred: {e}")
    finally:
        # 4. When the script is stopped, do one final save.
        print("\n[*] Sniffer stopped. Performing final save...")
        save_activity()
        print("[+] Done.")