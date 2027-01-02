# expect: CANOP-TAINT-COMMAND-INJECTION@12
# scope: inter-function
import subprocess as process
class Payload:
    def __init__(self, value):
        self.data = value
class Envelope:
    def __init__(self, value):
        self.request = Payload(value)
envelope = Envelope(input())
payload = envelope.request.data
process.run(payload, shell=True)
