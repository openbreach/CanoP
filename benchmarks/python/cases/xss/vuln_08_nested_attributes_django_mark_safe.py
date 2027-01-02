# expect: django.mark_safe@12
# scope: inter-function
from django.utils.safestring import mark_safe
class Payload:
    def __init__(self, value):
        self.data = value
class Envelope:
    def __init__(self, value):
        self.request = Payload(value)
envelope = Envelope(input())
payload = envelope.request.data
mark_safe(payload)
