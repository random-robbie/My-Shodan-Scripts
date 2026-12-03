#!/usr/bin/env python3
#
# milvus.py
# Search SHODAN for Attu, the official Milvus admin GUI (the `port:9091
# "milvus"` dork matches Attu installs and reverse proxies, not the Milvus
# REST API). An exposed Attu instance serves its own REST API
# unauthenticated — /api/v1/collections lists the vector collections
# behind the deployment's RAG pipelines.
#
# Author: random_robbie

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common import get_api_key, http_url, open_output

# Optionally hardcode your Shodan API key here, or leave empty to use $SHODAN_API_KEY
API_KEY = ""

import shodan
import requests

# Configuration
SEARCH_FOR = 'http.html:"attu"'
COLLECTIONS_PATH = "/api/v1/collections"
CFG_DIR = "cfg"
session = requests.Session()


def check_collections(ip, port):
    """Check whether the Attu collections API answers without a login."""
    print("[*] Testing: " + ip + " on Port: " + port + "[*]\n")
    try:
        url = http_url(ip, port) + COLLECTIONS_PATH
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
            "Connection": "close",
            "Accept": "application/json",
        }
        response = session.get(url, headers=headers, timeout=15, verify=False)
        if response.status_code == 200 and '"statusCode"' in response.text:
            with open_output(os.path.join(CFG_DIR, ip + "-milvus.json"), "a") as fh:
                fh.write(response.text + "\n")
            print("[*] Open Milvus admin (Attu) Whooops.. [*]\n")
        else:
            print("[*] Attu requires a login. [*]\n")
    except KeyboardInterrupt:
        sys.exit("Ctrl-c pressed ...")
    except Exception as e:
        print(e)
        print("[*] Nothing Found on IP:" + ip + " [*]\n")


def main():
    api = shodan.Shodan(get_api_key(API_KEY))
    result = api.search(SEARCH_FOR)
    for service in result["matches"]:
        check_collections(service["ip_str"], str(service["port"]))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("Ctrl-c pressed ...")
    except Exception as e:
        sys.exit("Error: %s" % e)
