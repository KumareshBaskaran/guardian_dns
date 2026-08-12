# intelligence.py
import requests
import time

# A simple, hard-coded list of countries often associated with malicious cyber activity.
# This is a basic example; real-world systems use more sophisticated threat feeds.
HIGH_RISK_COUNTRIES = ["China", "Russia", "North Korea", "Iran"]

# A list of organizations that are well-known and generally trusted.
KNOWN_GOOD_ORGS = ["Google", "Amazon", "Microsoft", "Cloudflare", "Facebook", "Apple", "Netflix"]

def get_ip_details(ip_address):
    """
    Gets geolocation and ownership details for an IP address using the ip-api.com API.
    """
    # This is a free API that does not require a key.
    API_URL = f"http://ip-api.com/json/{ip_address}"
    try:
        response = requests.get(API_URL)
        response.raise_for_status() # Raise an exception for bad status codes (4xx or 5xx)
        data = response.json()
        
        # Be polite to the free API, especially if we make many requests.
        time.sleep(0.5) 

        if data['status'] == 'success':
            return {
                'country': data.get('country'),
                'city': data.get('city'),
                'org': data.get('org'),
                'isp': data.get('isp')
            }
        else:
            return {'error': 'Failed to retrieve details'}
            
    except requests.exceptions.RequestException as e:
        print(f"API request failed for {ip_address}. Error: {e}")
        return {'error': 'API request failed'}

def assess_connection_risk(ip_details):
    """
    Performs a simple risk assessment based on the IP details.
    Returns a dictionary with a risk level and a description.
    """
    if 'error' in ip_details:
        return {'level': 'Unknown', 'description': 'Could not retrieve IP details'}

    country = ip_details.get('country')
    org = ip_details.get('org', '')

    # Rule 1: Check for high-risk countries
    if country in HIGH_RISK_COUNTRIES:
        return {'level': 'High', 'description': f'Connection to high-risk country: {country}'}
    
    # Rule 2: Check for known good organizations
    for good_org in KNOWN_GOOD_ORGS:
        if good_org.lower() in org.lower():
            return {'level': 'Info', 'description': f'Known service: {org}'}

    # Default case if no other rules match
    return {'level': 'Low', 'description': f'Unclassified connection to {org}'}