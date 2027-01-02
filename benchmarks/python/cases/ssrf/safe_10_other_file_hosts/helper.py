# helper
from urllib.parse import urlparse
def allowed_url(url):
    if urlparse(url).netloc not in {"api.example.com"}:
        raise ValueError(url)
    return url
