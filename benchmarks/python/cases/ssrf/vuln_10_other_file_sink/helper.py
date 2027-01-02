# helper
import requests
def fetch(url):
    return requests.get(url, timeout=5).text
