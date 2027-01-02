# expect: py.marshal@12
# scope: inter-function
import marshal
class Payload:
    def __init__(self, value):
        self.data = value
class Envelope:
    def __init__(self, value):
        self.request = Payload(value)
envelope = Envelope(input())
payload = envelope.request.data
marshal.loads(payload)
