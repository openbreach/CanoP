# expect: flask.redirect@12
# scope: inter-function
from flask import redirect as go_to
class Payload:
    def __init__(self, value):
        self.data = value
class Envelope:
    def __init__(self, value):
        self.request = Payload(value)
envelope = Envelope(input())
payload = envelope.request.data
go_to(payload)
