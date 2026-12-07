# STRIDE per element

Weaknesses first (by severity), then exit points and unanswered link questions, then the rest. STRIDE letters: S Spoofing, T Tampering, R Repudiation, I Information disclosure, D Denial of service, E Elevation of privilege. Risk ratings are left to the team.

| Element | Type | STRIDE | Data classes | Boundary crossings | Existing controls / applies to | Notes |
|---|---|---|---|---|---|---|
| HTTP client -> ANY /admin handler | Data flow | T I D | - | Internet, container: web | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| HTTP client -> ANY /admin/login handler | Data flow | T I D | - | Internet, container: web | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client | External entity | S R | - | - | - | inbound caller: verify authentication on every entry point |
| ANY /admin handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| ANY /admin/login handler | Process | S T R I D E | - | - | none | entry point |
| no authentication control detected on ANY /admin/login | Weakness (info) | S E | - | - | ep:mh45a2fesh | CWE-306 Entry point without a detected authentication control (review) at app/example/urls.py:20 |

## Data assets

| Data class | Processed by | Stored in | Leaves the system via |
|---|---|---|---|
