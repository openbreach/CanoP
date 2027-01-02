# expect: CANOP-TAINT-SQL-INJECTION@12
# scope: inter-function
import sqlite3
class Payload:
    def __init__(self, value):
        self.data = value
class Envelope:
    def __init__(self, value):
        self.request = Payload(value)
envelope = Envelope(input())
payload = envelope.request.data
cursor.execute(payload)
