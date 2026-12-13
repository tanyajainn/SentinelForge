from .gateway import Gateway
from .engine import Decision

class ContextualGateway(Gateway):
    def __init__(self, tools, policies, audit, destinations):
        super().__init__(tools, policies, audit)
        self.destinations = dict(destinations)

    def evaluate(self, tool, arguments):
        decision = super().evaluate(tool, arguments)
        if not decision.allowed:
            return decision

        if tool in self.destinations:
            url = arguments.get("url")
            if not self.destinations[tool].permits(url):
                return Decision(False, 100, "Destination denied")

        return decision
