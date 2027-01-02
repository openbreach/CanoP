# expect: CANOP-TAINT-CODE-INJECTION@11
# scope: inter-function
class Payload:
    def __init__(self, value):
        self.data = value
class Envelope:
    def __init__(self, value):
        self.request = Payload(value)
envelope = Envelope(input())
payload = envelope.request.data
eval(payload)
