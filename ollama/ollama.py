import shodan
import requests
import json

# Replace 'YOUR_API_KEY' with your actual Shodan API key
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common import get_api_key, http_url, open_output

# Optionally hardcode your Shodan API key here, or leave empty to use $SHODAN_API_KEY
API_KEY = ""
SHODAN_API_KEY = get_api_key(API_KEY)
OUTPUT_FILE = 'output.txt'

def main():
    # Initialize the Shodan API
    api = shodan.Shodan(SHODAN_API_KEY)

    # Search for devices
    query = 'port:11434 http.html:"Ollama is running" country:"US"'
    results = api.search(query)

    # Iterate through the results
    for result in results['matches']:
        ip = result['ip_str']
        port = result['port']
        print(f"Found IP: {ip} on port: {port}")

        # Send a request to the local Ollama API
        url = http_url(ip, port) + "/api/generate"
        payload = {
            "model": "llama3.2",
            "prompt": "Why is the sky blue?"
        }

        try:
            response = requests.post(url, json=payload)
            if response.status_code == 200:
                # Write the IP and port to the output file
                with open_output(OUTPUT_FILE, 'a') as f:
                    f.write(f"{ip}:{port}\n")
                print(f"Response received from {ip}:{port}, logged to {OUTPUT_FILE}")
            else:
                print(f"Failed to get a valid response from {ip}:{port}")
        except requests.exceptions.RequestException as e:
            print(f"Error connecting to {ip}:{port} - {e}")

if __name__ == "__main__":
    main()
