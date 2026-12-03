#!/usr/bin/env python3
#
# qdrant.py
# Search SHODAN for Qdrant vector databases (default port 6333). Qdrant
# serves /collections without authentication by default, listing every
# vector collection — the embeddings behind RAG pipelines and the payload
# data stored beside them.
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
SEARCH_FOR = 'port:6333 http.html:"qdrant"'
COLLECTIONS_PATH = "/collections"
CFG_DIR = "cfg"
session = requests.Session()


def check_collections(ip, port):
    """Check whether the Qdrant collections API answers without a key."""
    print("[*] Testing: " + ip + " on Port: " + port + "[*]\n")
    try:
        url = http_url(ip, port) + COLLECTIONS_PATH
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
            "Connection": "close",
            "Accept": "application/json",
        }
        response = session.get(url, headers=headers, timeout=15, verify=False)
        if response.status_code == 200 and '"collections"' in response.text:
            with open_output(os.path.join(CFG_DIR, ip + "-qdrant.json"), "a") as fh:
                fh.write(response.text + "\n")
            print("[*] Open Qdrant database Whooops.. [*]\n")
        else:
            print("[*] Qdrant requires an API key. [*]\n")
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
