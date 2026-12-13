# AI execution trust boundaries

Execution scopes must be created by trusted application code,
never by an AI model or external document.

Scopes deny execution by default and restrict permitted tools.
The existing protected gateway still enforces argument policies,
approval requirements, sensitive-data screening and audit logging.

External content carries no execution authority.
Applications must route tool execution through the scoped gateway.

Trust labels alone cannot prevent model manipulation.
This module is not an operating-system sandbox.
Direct access to underlying tools must be restricted by the host.
