# Threat Model

## Protected assets

Tool permissions, credentials, sensitive outputs, approval tokens
and security audit records.

## Threats considered

- Direct and indirect prompt injection
- Unauthorized tool invocation
- Unexpected tool arguments
- Credential disclosure
- Unauthorized destinations
- Approval replay and argument substitution
- Historical audit record modification

## Trust assumptions

The application controls tool registration, policy configuration,
approval issuance and audit key storage. The AI agent cannot directly
access these privileged components or bypass the gateway.

## Out of scope

Operating-system compromise, arbitrary code execution by the agent,
malicious registered tools, compromised administrators, complete
network isolation and guaranteed prompt injection prevention.
