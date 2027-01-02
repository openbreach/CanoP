# expect: django.redirect@6
# scope: intra
import django.shortcuts as shortcuts
from flask import request as web_request
payload = web_request.args.get('q')
shortcuts.redirect(payload)
