# expect: none
# scope: intra
import requests
from django.core.cache import cache
cache.get(input())
