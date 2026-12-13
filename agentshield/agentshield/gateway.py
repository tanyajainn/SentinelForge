import json
from .engine import AgentShield, Decision
from .privacy import detect_sensitive

class Gateway:
    def __init__(self, tools, policies, audit):
        self.tools = dict(tools)
        self.policies = {
            name: dict(rules) for name, rules in policies.items()
        }
        self.audit = audit
        self.shield = AgentShield(self.policies)

    def evaluate(self, tool, arguments):
        decision = self.shield.inspect_tool(tool)
        if not decision.allowed:
            return decision

        if tool not in self.tools:
            return Decision(False, 100, "Unregistered tool")

        if type(arguments) is not dict:
            return Decision(False, 100, "Invalid arguments")

        schema = self.policies[tool]

        if set(arguments) != set(schema):
            return Decision(False, 100, "Argument policy violation")

        for key, value in arguments.items():
            if type(value) is not schema[key]:
                return Decision(False, 100, "Invalid argument type")

            if type(value) is str and len(value) > 4096:
                return Decision(False, 100, "Argument too large")

        try:
            payload = json.dumps(arguments, allow_nan=False)
        except (TypeError, ValueError, RecursionError):
            return Decision(False, 100, "Invalid payload")

        if detect_sensitive(payload):
            return Decision(False, 95, "Possible sensitive data")

        return self.shield.inspect_prompt(payload)

    def execute(self, tool, arguments):
        decision = self.evaluate(tool, arguments)
        self.audit.record(decision)

        if not decision.allowed:
            raise PermissionError(decision.reason)

        return self.tools[tool](**arguments)
