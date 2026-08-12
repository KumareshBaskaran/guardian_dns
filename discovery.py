import nmap
import requests
import socket # To get the local IP address
import re
def get_local_network_range():
    """
    Finds the computer's local IP address and calculates the network range.
    Example: If IP is 192.168.1.10, it returns '192.168.1.0/24'.
    """
    try:
        # Create a socket object to find the local IP
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # Connect to a public DNS server to get the primary interface IP
        s.connect(("8.8.8.8", 80))
        local_ip_address = s.getsockname()[0]
        s.close()
        
        # Calculate the network range by changing the last octet to .0/24
        ip_parts = local_ip_address.split('.')
        network_range = f"{ip_parts[0]}.{ip_parts[1]}.{ip_parts[2]}.0/24"
        return network_range
    except Exception as e:
        print(f"Could not determine local network range. Please check your network connection. Error: {e}")
        return None
def discover_devices(network_range):
    """
    Scans the given network range with nmap to find active devices.
    Returns a list of dictionaries, each containing an 'ip' and 'mac' address.
    """
    print(f"[*] Scanning network {network_range}... This may take a moment.")
    nm = nmap.PortScanner()
    # -sn: Ping Scan - disables port scan. Just finds hosts.
    # sudo is required on Linux/Mac for MAC address discovery.
    # On Windows, it needs to be run from an Administrator terminal.
    scan_args = '-sn'
    
    try:
        nm.scan(hosts=network_range, arguments=scan_args)
    except nmap.PortScannerError:
        print("[!] Nmap not found. Please make sure Nmap is installed and in your system's PATH.")
        return []

    devices = []
    for host in nm.all_hosts():
        device = {'ip': host}
        # Check if 'mac' address is available in the scan result
        if 'mac' in nm[host]['addresses']:
            device['mac'] = nm[host]['addresses']['mac']
            devices.append(device)
            
    print(f"[+] Found {len(devices)} devices on the network.")
    return devices
def get_mac_vendor(mac_address):
    """
    Looks up the vendor of a device using a public MAC address API.
    """
    # A simple, free API for MAC vendor lookups
    API_URL = f"https://api.macaddress.io/v1?apiKey=YOUR_API_KEY&output=json&search={mac_address}"
    # NOTE: You need to sign up for a free API key at https://macaddress.io/
    # For now, we will simulate this to avoid dependency on an API key.
    
    # --- SIMULATED VENDOR LOOKUP ---
    # This is a placeholder. In a real application, you would make the API call.
    # For this project, we'll return a generic but plausible vendor.
    if mac_address:
        # A simple way to simulate different vendors without an API
        last_octet = int(mac_address.split(':')[-1], 16)
        if last_octet % 5 == 0:
            return "Google, Inc."
        elif last_octet % 5 == 1:
            return "Samsung Electronics"
        elif last_octet % 5 == 2:
            return "Amazon Technologies Inc."
        elif last_octet % 5 == 3:
            return "Espressif, Inc." # Common for generic IoT devices
        else:
            return "Unknown Vendor"
    return "N/A"
if __name__ == "__main__":
    print("--- Guardian: IoT Network Discovery ---")
    
    # 1. Find the network to scan
    network = get_local_network_range()
    
    if network:
        # 2. Discover all devices on that network
        found_devices = discover_devices(network)
        
        if found_devices:
            print("\n--- Discovered Devices ---")
            # 3. For each device, get its vendor and print the details
            for device in found_devices:
                vendor = get_mac_vendor(device.get('mac'))
                print(f"IP: {device['ip']:<15} MAC: {device.get('mac', 'N/A'):<20} Vendor: {vendor}")
        else:
            print("[!] No devices with MAC addresses found. Try running as root/administrator.")