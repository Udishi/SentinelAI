# Development status

## Compatibility assessment
Reusable: pipeline, rules, incidents with audit trail, risk, ML, explain (evidence citations),
governance (human-only decisions), recommendations, login.
Gaps: only alerts are stored (not all events), there are no database migrations, one user with no roles,
no device or domain fields, and rules are Python code rather than data.

## Plan
1. DONE: Purple Team evaluation (feature 4, except replaying historical events)
2. Event storage with migrations; alert explanations and analyst feedback (5, 6)
3. Storyline and relationship graph (2, 7)
4. Restricted-schema hunting and YAML rules with approval (3, 8)
5. Response simulation with approval (9)
6. Agents, copilot, local-model privacy mode (1, 10, 11)
Pages (12) are added with each milestone.

## Not started
Features 1-3 and 5-11 as specified. Roles and permissions. Architecture diagrams and API documentation.

## Evaluation caveat
Scenarios are synthetic and written for this project. Results do not predict real-world accuracy.

## Measured results (default settings, 20 runs per scenario, seed 1)
Unit tests: 104 passed (Linux, Python 3.12).

| Version | Recall | Precision | False-positive rate |
|---|---|---|---|
| Rules only | 33% | 56% | 39% |
| Rules + ML | 50% | 62% | 46% |

Missed: bad-IP login, unusual data access, suspicious connection.
False positives: approved admin change, many users behind one office IP.

## Milestone 2
Done: event storage with migrations, alert explanations, analyst verdicts, recurring false-positive flag.
Not done from feature 6: proposing, testing, approving and versioning rule changes.
Stored events have no retention limit yet.
Unit tests after milestone 2: 107 passed (Linux, Python 3.12).

## Milestone 2b
Brute-force threshold and window can be tested on stored events and synthetic scenarios, then approved
and versioned by a signed-in person. Other rules are not tunable. Replay covers the latest 5000 failed logins.
Unit tests: 109 passed (Linux, Python 3.12).

## Milestone 3
Done: IP/user/device graph, storylines with event IDs and ATT&CK order, two inference rules, analyst confirm/reject.
Not done: domain, incident and event nodes. Graph shows up to 10 entities per column from the latest 2000 events.
