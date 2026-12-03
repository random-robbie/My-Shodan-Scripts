#!/usr/bin/env python3
#
# weaviate.py
# Search SHODAN for Weaviate vector databases (default port 8080). An
# exposed instance serves /v1/schema and /v1/meta without a key — every
# class definition, and the version and modules in use.
#
# Author: random_robbie

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common import get_api_key, open_output

# Optionally hardcode your Shodan API key here, or leave empty to use $SHODAN_API_KEY
API_KEY = ""

import shodan
import requests

# Configuration
SEARCH_FOR = 'port:8080 "weaviate"'
SCHEMA_PATH = "/v1/schema"
META_PATH = "/v1/meta"
CFG_DIR = "cfg"
session = requests.Session()


def check_schema(ip, port):
    """Check whether the Weaviate schema API answers without a key."""
    print("[*] Testing: " + ip + " on Port: " + port + "[*]\n")
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
        "Connection": "close",
        "Accept": "application/json",
    }
    try:
        url = "http://" + ip + ":" + port + SCHEMA_PATH
        response = session.get(url, headers=headers, timeout=15, verify=False)
        if response.status_code == 200 and '"classes"' in response.text:
            with open_output(os.path.join(CFG_DIR, ip + "-weaviate.json"), "a") as fh:
                fh.write(response.text + "\n")
            print("[*] Open Weaviate database Whooops.. [*]\n")
            return
        # Fall back to /v1/meta — version and module info unauthenticated.
        url = "http://" + ip + ":" + port + META_PATH
        response = session.get(url, headers=headers, timeout=15, verify=False)
        if response.status_code == 200 and '"modules"' in response.text:
            with open_output(os.path.join(CFG_DIR, ip + "-weaviate-meta.json"), "a") as fh:
                fh.write(response.text + "\n")
            print("[*] Weaviate meta exposed Whooops.. [*]\n")
        else:
            print("[*] Weaviate requires an API key. [*]\n")
    except KeyboardInterrupt:
        sys.exit("Ctrl-c pressed ...")
    except Exception as e:
        print(e)
        print("[*] Nothing Found on IP:" + ip + " [*]\n")


def main():
    api = shodan.Shodan(get_api_key(API_KEY))
    result = api.search(SEARCH_FOR)
    for service in result["matches"]:
        check_schema(service["ip_str"], str(service["port"]))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("Ctrl-c pressed ...")
    except Exception as e:
        sys.exit("Error: %s" % e)
