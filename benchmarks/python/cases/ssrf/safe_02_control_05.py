# expect: none
# scope: intra
import requests as http_client
endpoint = 'https://api.example.test/status'
http_client.get(endpoint)
