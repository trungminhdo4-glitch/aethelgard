# Harmless demo fixture. ModelGate reads this file as text; nothing here is ever executed.
import urllib.request


class DemoModel:
    def fetch_card(self):
        # Static pattern for the demo (MG-NET-002). The host is reserved and does not resolve.
        return urllib.request.urlopen("https://example.invalid/card")
