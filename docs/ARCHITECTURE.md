# Data flow

```mermaid
flowchart TD
    A[Windows channels] --> B[Bounded PowerShell polling]
    B --> C[Normalized Python events]
    C --> D[Legacy and JSON rules]
    D --> E[(SQLite transaction)]
    E --> F[Local reports]
    E --> G[Leased notifications]
    E --> H[Optional signed summaries]
    I[Scoped AgentShield decisions] --> E
    H --> J[Private viewer cache]
```

Windows owns the logs. The user owns the profile and can change it. Correlation state, alert insertion and cursor advancement share a transaction. Notifications execute outside the transaction. SMTP acknowledgement lost during a crash can cause duplicates. A host must explicitly integrate AgentShield. Campus signing assumes each endpoint and its viewer share a separate secret.
