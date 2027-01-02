# expect: none
# scope: intra
import requests
from app.settings import API_URL
requests.get(f'{API_URL}/users/{input()}')
