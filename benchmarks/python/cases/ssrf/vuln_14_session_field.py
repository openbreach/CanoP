# expect: py.requests.post@9
# scope: inter-function
import requests
class Api:
    def __init__(self):
        self.http = requests.Session()
    def send(self, url):
        self.http.post(url)
Api().send(input())
