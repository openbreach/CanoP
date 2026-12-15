# expect: django.redirect@5
import django.shortcuts as shortcuts
from flask import request as web_request
payload = web_request.args.get('q')
shortcuts.redirect(payload)
