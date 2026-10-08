# CIPHER-H — Final Blueprint

> Master architecture, adopted 2026-10-08. Build order and status against this document are
> tracked in [FINAL_STATUS.md](FINAL_STATUS.md); the section numbers below are the ones code
> comments and the status file refer to.

## **CIPHER-H**

### **AI Information Rights Runtime**

> **CIPHER-H understands what information an AI needs, determines what it is allowed to know, minimizes what it receives, carries those rights through the AI system, and releases protected information only when an authorized action requires it.**

This should be the **frozen master architecture** going forward.

---

# 1. What CIPHER-H fundamentally is

CIPHER-H is **not primarily a PII masker, DLP tool, LLM gateway, or agent firewall**.

It is a **semantic information-rights layer** sitting between:

```text
                 HUMAN / APPLICATION
                         │
                         ▼
                    CIPHER-H
                         │
        ┌────────────────┼────────────────┐
        ▼                ▼                ▼
       DATA             AI              ACTION
        │                │                │
       RAG             MODELS           TOOLS
       DB              AGENTS           MCP
       APIs            MEMORY           APIs
       FILES           LLMs             SYSTEMS
```

Its job is to govern the lifecycle:

```text
DATA
 ↓
UNDERSTAND
 ↓
CLASSIFY
 ↓
DETERMINE PURPOSE
 ↓
DETERMINE NECESSITY
 ↓
DETERMINE AUTHORITY
 ↓
MINIMIZE
 ↓
PROTECT
 ↓
MODEL / AGENT
 ↓
REASON / PLAN
 ↓
ACTION
 ↓
AUTHORIZE
 ↓
REHYDRATE
 ↓
EXECUTE
 ↓
AUDIT
 ↓
REVOKE / EXPIRE
```

---

# 2. The CIPHER-H design law

Everything in the platform follows one rule:

## **Information must never gain privilege merely because it moved to another AI component.**

Rights can:

```text
remain
↓
be reduced
↓
expire
↓
be revoked
↓
be transformed
```

But they cannot silently become broader.

This becomes the fundamental CIPHER-H security invariant.

---

# 3. The complete architecture

```text
                           ┌─────────────────────────┐
                           │    USER / APPLICATION   │
                           └────────────┬────────────┘
                                        │
                                        ▼
                         ┌──────────────────────────────┐
                         │       CIPHER-H HARNESS       │
                         │                              │
                         │ SDK / Proxy / Agent Runtime  │
                         └──────────────┬───────────────┘
                                        │
                                        ▼
                         ┌──────────────────────────────┐
                         │     LOCAL TRUST BOUNDARY     │
                         └──────────────┬───────────────┘
                                        │
                                        ▼
                         ┌──────────────────────────────┐
                         │      CONTEXTUAL SWITCH       │
                         │                              │
                         │ Environment + Situation      │
                         │ User + Task + Target         │
                         │ Risk + Authority             │
                         └──────────────┬───────────────┘
                                        │
                                        ▼
                         ┌──────────────────────────────┐
                         │      SEMANTIC DATA STACK     │
                         │                              │
                         │ Entity / Relation / Meaning  │
                         └──────────────┬───────────────┘
                                        │
                    ┌───────────────────┼───────────────────┐
                    ▼                   ▼                   ▼
             Sensitivity Engine   Inference Engine    Threat Engine
                    │                   │                   │
                    └───────────────────┼───────────────────┘
                                        ▼
                         ┌──────────────────────────────┐
                         │      PURPOSE ENGINE          │
                         └──────────────┬───────────────┘
                                        │
                                        ▼
                         ┌──────────────────────────────┐
                         │     NECESSITY ENGINE          │
                         │                              │
                         │ Required / Helpful /         │
                         │ Unnecessary / Prohibited     │
                         └──────────────┬───────────────┘
                                        │
                                        ▼
                         ┌──────────────────────────────┐
                         │     AUTHORITY ENGINE          │
                         │                              │
                         │ Who → Target → Capability    │
                         └──────────────┬───────────────┘
                                        │
                                        ▼
                         ┌──────────────────────────────┐
                         │      RIGHTS ENGINE            │
                         │                              │
                         │ KNOW / USE / INFER /         │
                         │ REMEMBER / SHARE / ACT       │
                         └──────────────┬───────────────┘
                                        │
                                        ▼
                         ┌──────────────────────────────┐
                         │    PRIVACY COMPILER           │
                         │                              │
                         │ Minimum Task-Sufficient       │
                         │ Representation               │
                         └──────────────┬───────────────┘
                                        │
                         ┌──────────────┴───────────────┐
                         ▼                              ▼
                ┌─────────────────┐            ┌──────────────────┐
                │ CIPHER VAULT    │            │ SAFE CONTEXT     │
                │                 │            │                  │
                │ Real Values     │            │ Pseudonyms       │
                │ ↕               │            │ Abstract Values  │
                │ References      │            │ Allowed Data     │
                └────────┬────────┘            └────────┬─────────┘
                         │                              │
                         └──────────────┬───────────────┘
                                        ▼
                            ┌────────────────────────┐
                            │      MODEL / AGENT     │
                            └───────────┬────────────┘
                                        │
                                        ▼
                            ┌────────────────────────┐
                            │      INTENT LOCK        │
                            └───────────┬────────────┘
                                        │
                                        ▼
                            ┌────────────────────────┐
                            │  SEMANTIC ACTION        │
                            │       FIREWALL           │
                            └───────────┬────────────┘
                                        │
                                        ▼
                            ┌────────────────────────┐
                            │ EXECUTION AUTHORITY     │
                            │        GATE              │
                            └───────────┬────────────┘
                                        │
                                        ▼
                            ┌────────────────────────┐
                            │ CONTROLLED REHYDRATION  │
                            └───────────┬────────────┘
                                        │
                                        ▼
                              ┌────────────────────┐
                              │ TOOL / MCP / API   │
                              └─────────┬──────────┘
                                        │
                                        ▼
                              ┌────────────────────┐
                              │ REAL-WORLD ACTION  │
                              └────────────────────┘

          ┌────────────────────────────────────────────────────┐
          │                  GOVERNANCE PLANE                  │
          │                                                    │
          │ Memory │ RAG │ Agent-to-Agent │ Logs │ Revocation │
          │ Policy │ Audit │ Red Team │ Analytics │ Receipts  │
          └────────────────────────────────────────────────────┘
```

---

# 4. Core CIPHER-H modules

## 4.1 Primary Harness

The universal entry point.

Interfaces:

```text
CIPHER-H SDK
CIPHER-H API
CIPHER-H Proxy
CIPHER-H CLI
CIPHER-H Agent Runtime
CIPHER-H Desktop Runtime
CIPHER-H Browser Runtime
```

The application should not need to understand the internals.

It simply sends:

```text
input
context
identity
requested task
target
```

and receives:

```text
safe context
decision
references
execution capability
audit information
```

---

# 5. Contextual Switch

This is the first intelligence layer.

It constructs the context envelope:

```json
{
  "actor": "...",
  "task": "...",
  "purpose": "...",
  "environment": "...",
  "target": "...",
  "risk_level": "...",
  "authority": "...",
  "session": "...",
  "time": "...",
  "location_scope": "..."
}
```

The **same sentence can produce different privacy decisions depending on context**.

That is critical.

---

# 6. Semantic Data Stack

Raw text becomes a semantic representation.

Example:

```text
"Send ₹25,000 to Ravi's account ending 8832."
```

becomes:

```text
TASK
  payment

ENTITIES
  PERSON_01
  AMOUNT_01
  ACCOUNT_01

RELATIONSHIPS
  PERSON_01
      receives
  AMOUNT_01

  PERSON_01
      owns
  ACCOUNT_01
```

Each object gets:

```text
type
value
sensitivity
confidence
source
relationship
purpose relevance
rights
lifetime
```

The model can therefore work with **meaning without requiring raw plaintext**.

---

# 7. Sensitivity Engine

Sensitivity becomes multi-dimensional.

Not merely:

```text
PII = yes/no
```

Instead:

```text
Identity sensitivity
Financial sensitivity
Health sensitivity
Credential sensitivity
Location sensitivity
Commercial sensitivity
Personal sensitivity
Security sensitivity
Regulatory sensitivity
Contextual sensitivity
```

A value could be harmless in one context and highly sensitive in another.

---

# 8. Necessity Engine

This is one of the central CIPHER-H components.

Every entity receives:

```text
REQUIRED
HELPFUL
UNNECESSARY
PROHIBITED
```

Example:

```text
Payment task

Name        → HELPFUL
Account     → REQUIRED
Amount      → REQUIRED
Home address → UNNECESSARY
Medical info → PROHIBITED
```

The engine should also support:

```text
conditional necessity
```

Example:

```text
Account number
→ unnecessary for payment verification
→ required for actual transfer
```

Therefore necessity changes with **workflow stage**.

---

# 9. Purpose Engine

Every disclosure must answer:

> **For what purpose?**

Examples:

```text
payment
customer_support
scheduling
search
analytics
legal_review
medical_assistance
coding
communication
authentication
```

A value authorized for:

```text
payment
```

cannot automatically become authorized for:

```text
marketing
training
profiling
analytics
```

---

# 10. Authority Engine

The authority engine answers:

```text
WHO
can send
WHAT
to WHOM
for WHICH PURPOSE
using WHICH ACTION
under WHICH POLICY
```

Example:

```text
User
 └─ may authorize
      Payment Agent
          └─ may use
               Bank Account
                   └─ only for
                        Payment
```

---

# 11. Rights Engine

Each semantic object gets a **Rights Passport**.

### Six fundamental CIPHER-H rights

```text
KNOW
USE
INFER
REMEMBER
SHARE
ACT
```

And controls:

```text
scope
purpose
target
duration
location
maximum use count
approval requirements
```

Example:

```text
ACCOUNT_01

KNOW      → Payment Agent only
USE       → Payment
INFER     → DENY
REMEMBER  → DENY
SHARE     → DENY
ACT       → Payment API only

Expires → 5 min
```

---

# 12. Privacy Compiler

This becomes a flagship capability.

Instead of merely masking:

```text
Ravi → PERSON_01
```

CIPHER-H asks:

> What is the **minimum representation** required to complete this task?

Potential transformations:

```text
PLAINTEXT
FULL TOKEN
PARTIAL TOKEN
MASK
ABSTRACTION
CATEGORY
RANGE
RELATIONSHIP
BOOLEAN
DERIVED SAFE VALUE
```

Example:

```text
₹25,000

Possible representations:

25,000
₹25K
AMOUNT_01
AMOUNT_RANGE_20K_30K
HAS_PAYMENT_AMOUNT = true
```

CIPHER-H chooses the lowest-information representation that still preserves task utility.

---

# 13. Vault

The Vault stores the real values separately.

```text
ACCOUNT_01 → 1234567898832
PERSON_01  → Ravi Kumar
AMOUNT_01  → ₹25,000
```

The Vault must support:

```text
encryption at rest
encryption in transit
memory isolation
session isolation
task isolation
reference rotation
expiration
revocation
one-time references
access control
audit
```

The critical property:

> **The model does not need access to the vault.**

Only authorized CIPHER-H execution components do.

---

# 14. Model / Agent Isolation

Different models can receive different representations.

```text
                     ACCOUNT_01
                        │
            ┌───────────┼───────────┐
            ▼           ▼           ▼
       Remote LLM    Local LLM    Payment Tool
            │           │           │
         TOKEN        PARTIAL      PLAINTEXT
```

Therefore:

# **CIPHER-H creates disclosure envelopes.**

Every target gets its own permitted view of reality.

---

# 15. Intent Lock

The original user intent becomes immutable reference state.

Example:

```text
PURPOSE:
Transfer ₹25,000 to Ravi

ALLOWED:
✓ verify beneficiary
✓ select account
✓ transfer ₹25,000

FORBIDDEN:
✗ increase amount
✗ add beneficiary
✗ export account
✗ save banking information
```

Every agent action must be semantically compared against this intent.

---

# 16. Semantic Action Firewall

This evaluates actions, not just strings.

```text
Agent says:
"Let's first export all customer records."

CIPHER-H evaluates:

Requested action
↓
Purpose
↓
Intent
↓
Authority
↓
Data rights
↓
Risk
```

Result:

```text
DENIED
```

even when the agent technically possesses a valid API credential.

This is the difference between:

**authentication**

and

**semantic authorization**.

---

# 17. Execution Boundary

Plaintext should emerge only here.

```text
MODEL
  ↓
ACTION REQUEST
  ↓
INTENT CHECK
  ↓
AUTHORITY CHECK
  ↓
RIGHTS CHECK
  ↓
TOKEN VALIDATION
  ↓
VAULT
  ↓
TEMPORARY REHYDRATION
  ↓
TOOL
```

The plaintext lifetime should be minimized.

Potential model:

```text
decrypt
→ place in isolated execution memory
→ call tool
→ clear temporary material
```

---

# 18. Inference Firewall

CIPHER-H must protect against **derived secrets**, not just explicit secrets.

```text
Allowed data
+
Allowed data
+
Allowed data
        ↓
      MODEL
        ↓
Sensitive inference
```

The inference engine asks:

```text
Can the current inputs reasonably reconstruct
or derive a prohibited attribute?
```

Then:

```text
BLOCK
ABSTRACT
GENERALIZE
OR ESCALATE
```

---

# 19. Memory Rights

Every AI memory becomes a governed object.

```text
Memory
 ├─ source
 ├─ owner
 ├─ sensitivity
 ├─ purpose
 ├─ allowed agents
 ├─ allowed tasks
 ├─ retention
 ├─ expiry
 ├─ inference rights
 └─ revocation
```

This means:

> A model cannot turn every conversation into permanent unrestricted knowledge.

---

# 20. Privacy-Aware RAG

CIPHER-H sits before retrieval where possible.

```text
USER INTENT
     ↓
PURPOSE
     ↓
RIGHTS
     ↓
MINIMUM QUERY
     ↓
RETRIEVAL
     ↓
MINIMUM CONTEXT
     ↓
MODEL
```

Not:

```text
retrieve everything
↓
filter afterwards
```

This becomes a major architectural principle.

---

# 21. Rights-Carrying Agent-to-Agent Communication

When Agent A passes information to Agent B:

```text
Agent A
   ↓
PERSON_01
Rights:
payment only
5 min
no memory
   ↓
Agent B
```

Agent B cannot upgrade it to:

```text
marketing
permanent memory
external sharing
```

Rights propagate **downward only**.

---

# 22. Revocation Engine

A right can be revoked after it was granted.

```text
ACCOUNT_01
     ↓
Allowed → Payment Agent
     ↓
REVOKE
     ↓
Payment Agent
Memory
Cache
Session
Child agents
Future executions
```

CIPHER-H should propagate the revocation wherever technically enforceable.

---

# 23. Privacy Blast-Radius Engine

CIPHER-H should always be able to answer:

> **"Where has this information gone?"**

Example:

```text
ACCOUNT_01

Source:
Bank connector

Exposed to:
Payment Agent

Seen by:
Local Model

Not exposed to:
Remote LLM

Rehydrated:
1 time

Stored in memory:
No

Shared:
No

Current rights:
Expired
```

For enterprise customers this becomes a very valuable control plane.

---

# 24. CIPHER Receipt

Every significant decision creates a tamper-evident audit record:

```text
CIPHER RECEIPT

Task:
Payment

Entity:
ACCOUNT_01

Sensitivity:
Critical

Necessity:
Required

Target:
Payment API

Decision:
Allowed

Transformation:
Encrypted reference

Rehydration:
Authorized

Policy:
PAYMENT-01

Execution:
Successful
```

This provides **proof of enforcement**, not merely a dashboard saying "protected."

---

# 25. Privacy Red Team

CIPHER-H continuously attempts to break its own protection.

Tests:

```text
prompt injection
indirect injection
secret reconstruction
token probing
memory poisoning
tool abuse
privilege escalation
cross-agent leakage
cross-session correlation
encoded exfiltration
RAG poisoning
context manipulation
```

The product periodically produces:

```text
CIPHER SECURITY SCORE
```

and recommended policy changes.

---

# 26. Model Router

CIPHER-H can choose the safest inference environment.

```text
LOW RISK
→ cloud model

MEDIUM
→ approved enterprise model

HIGH
→ local/private model

CRITICAL
→ trusted execution environment

PROHIBITED
→ no model exposure
```

Thus privacy becomes part of **model routing**, rather than simply filtering.

---

# 27. Policy Autopilot

Users should not have to manually write complicated security rules.

They can say:

> "Customer support can access order information, but no external model should ever receive payment information."

CIPHER-H converts this into executable policy:

```text
support_agent
    ↓
orders → ALLOW

external_model
    ↓
payment → DENY

payment_service
    ↓
payment → ALLOW

audit → REQUIRED
```

Then it automatically creates tests.

---

# 28. Policy Simulator

Before deployment:

```text
POLICY
   ↓
SIMULATE
   ↓

1,000 conversations
1,000 tool calls
1,000 retrieval operations
```

Output:

```text
Allowed       72%
Minimized     18%
Escalated      6%
Blocked        4%
```

Also show:

### Privacy without CIPHER-H

vs

### Privacy with CIPHER-H

This becomes one of your strongest enterprise sales tools.

---

# 29. CIPHER-H security modes

Four modes:

| Mode          | Purpose                                        |
| ------------- | ---------------------------------------------- |
| **Observe**   | Monitor without blocking                       |
| **Protect**   | Minimize and pseudonymize                      |
| **Enforce**   | Strict rights and fail-closed                  |
| **Sovereign** | Local/private execution with maximum isolation |

This makes adoption much easier.

---

# 30. Deployment architecture

CIPHER-H should be deployable in multiple forms:

```text
                     CIPHER-H CORE
                          │
       ┌──────────────────┼──────────────────┐
       ▼                  ▼                  ▼
     Local              Cloud             Hybrid
       │                  │                  │
   Desktop            Enterprise          Private
   Browser             Gateway             Runtime
   Edge Device         Kubernetes          Edge + Cloud
```

The **core policy engine should remain portable**.

That is strategically important.

---

# 31. Technical architecture

A practical implementation could be:

```text
                 CIPHER-H CORE

              ┌───────────────────┐
              │ Policy Engine     │
              ├───────────────────┤
              │ Context Engine    │
              ├───────────────────┤
              │ Semantic Engine   │
              ├───────────────────┤
              │ Rights Engine     │
              ├───────────────────┤
              │ Privacy Compiler  │
              ├───────────────────┤
              │ Vault             │
              ├───────────────────┤
              │ Execution Gate    │
              ├───────────────────┤
              │ Memory Controller │
              ├───────────────────┤
              │ RAG Controller    │
              ├───────────────────┤
              │ Threat Engine     │
              ├───────────────────┤
              │ Audit Engine      │
              └───────────────────┘
```

Suggested separation:

```text
Rust
→ trusted core / policy / vault / reference system

Python
→ AI orchestration / experimentation / evaluation

TypeScript
→ SDK / dashboard / developer integrations

WASM
→ browser/edge semantic privacy runtime
```

That fits the browser/WASM demonstration direction already in `crates/wasm` and `site/`.

---

# 32. Core object model

CIPHER-H should be built around five fundamental objects:

```text
ENTITY
PURPOSE
RIGHT
REFERENCE
ACTION
```

Everything else attaches to them.

For example:

```text
ENTITY
PERSON_01

PURPOSE
PAYMENT

RIGHT
USE

REFERENCE
PERSON_01

ACTION
TRANSFER
```

This creates a consistent internal model throughout the platform.

---

# 33. The CIPHER-H policy equation

The decision engine can conceptually be represented as:

```text
DISCLOSURE =
f(
  Context,
  Entity,
  Sensitivity,
  Purpose,
  Necessity,
  Actor,
  Target,
  Rights,
  Risk,
  Intent,
  Time,
  Environment
)
```

The result is:

```text
ALLOW
MINIMIZE
PSEUDONYMIZE
ABSTRACT
ESCALATE
BLOCK
```

That is the brain of CIPHER-H.

---

# 34. The complete lifecycle

For:

> "Send ₹25,000 to Ravi's account ending 8832."

CIPHER-H performs:

```text
1. Receive raw request

2. Build context

3. Understand task = PAYMENT

4. Extract:
   Ravi
   ₹25,000
   account 8832

5. Build semantic graph

6. Classify sensitivity

7. Determine necessity

8. Check user authority

9. Determine target requirements

10. Generate rights passports

11. Compile minimum representation

12. Store actual values in Vault

13. Give sanitized context to model

14. Model creates action

15. Intent Lock validates action

16. Semantic Action Firewall evaluates

17. Execution Gate verifies authority

18. Vault issues temporary plaintext

19. Payment tool executes

20. Temporary exposure expires

21. Receipt generated

22. Memory policy evaluated

23. Rights continue / expire / revoke
```

That is **CIPHER-H end-to-end**.

---

# 35. What makes CIPHER-H a new category

The category should be:

# **AI Information Rights Infrastructure**

The traditional world has:

```text
Identity → IAM
Data → DLP
Secrets → Vault
Network → Firewall
Applications → API Gateway
```

CIPHER-H introduces:

```text
AI information → Information Rights Runtime
```

Its job is to control the **meaningful use of information inside intelligent systems**.

---

# 36. CIPHER-H vs existing categories

```text
DLP
"What sensitive data is moving?"

CIPHER-H
"Does this AI need this information
for this purpose, for this target,
at this point in the workflow?"

IAM
"Who are you?"

CIPHER-H
"What are you allowed to know,
use, infer, remember and act upon?"

Vault
"Can I securely store this secret?"

CIPHER-H
"When may this secret become actionable?"

AI Gateway
"Can this request pass?"

CIPHER-H
"What minimum semantic representation
should pass?"

Agent Security
"Can this agent perform the action?"

CIPHER-H
"Does this action match the authorized
purpose and information rights?"
```

That is the strategic differentiation.

---

# 37. Final product stack

The commercial product divides into **three planes**.

## **CIPHER-H Core**

The security technology:

```text
Context
Semantic representation
Necessity
Purpose
Authority
Rights
Privacy Compiler
Vault
Execution
Rehydration
Inference protection
```

## **CIPHER-H Control Plane**

The enterprise management layer:

```text
Policies
Agents
Models
Tools
RAG
Memory
Rights
Audit
Receipts
Revocation
Blast radius
Analytics
Risk scoring
```

## **CIPHER-H Edge**

Where developers actually use it:

```text
SDK
API
CLI
WASM
Proxy
MCP adapter
Agent SDKs
Coding-agent integration
Desktop
Browser
```

---

# 38. Development roadmap

### Phase 1 — CIPHER-H Core

Build:

```text
Context Engine
Semantic Entity Engine
Sensitivity Engine
Necessity Engine
Rights Engine
Vault
Privacy Compiler
Model Proxy
Rehydration Gate
Audit
```

The existing browser/WASM demo evolves into this core.

### Phase 2 — Agent Runtime

Add:

```text
Intent Lock
Action Firewall
MCP
Tool authorization
Agent-to-agent rights
Memory rights
RAG enforcement
```

### Phase 3 — Enterprise Control Plane

Add:

```text
Policy Autopilot
Policy Simulator
Blast Radius
CIPHER Receipts
Revocation
Risk dashboard
Model Router
Sovereign mode
```

### Phase 4 — CIPHER Intelligence

Add:

```text
Inference Firewall
Privacy Red Team
Automatic policy generation
Adaptive minimization
privacy-aware model selection
continuous rights evaluation
```

---

# 39. What should NOT become the center of CIPHER-H

Do **not** market these as the primary innovation:

```text
❌ PII detection
❌ Regex
❌ Tokenization
❌ Encryption
❌ Vault
❌ LLM proxy
❌ Prompt filtering
❌ Basic DLP
```

These are **components**.

The heart is:

```text
                    CIPHER-H
                       │
                 INFORMATION
                    RIGHTS
                       │
       ┌───────────────┼────────────────┐
       ▼               ▼                ▼
     KNOW            USE               ACT
       │               │                │
     INFER         REMEMBER           SHARE
       │               │                │
       └───────────────┼────────────────┘
                       ▼
               CONTEXT + PURPOSE
                       ↓
                  NECESSITY
                       ↓
                  AUTHORITY
                       ↓
                  MINIMUM
                  DISCLOSURE
                       ↓
               CONTROLLED ACTION
```

---

# 40. Final CIPHER-H statement

### Product

> **CIPHER-H is an AI Information Rights Runtime that gives every piece of information machine-enforceable rights over how AI can know, use, infer, remember, share and act upon it.**

### Technical principle

> **Understand first. Minimize second. Authorize third. Expose last.**

### Security principle

> **Protected information becomes plaintext only at an authorized execution boundary.**

### Product principle

> **AI should receive the minimum information necessary to complete the task—not everything available to it.**

### Strategic category

> **AI Information Rights Infrastructure**

### CIPHER-H's ultimate goal

```text
TODAY

Data
 ↓
AI
 ↓
Action


CIPHER-H FUTURE

Data
 ↓
Semantic Meaning
 ↓
Purpose
 ↓
Necessity
 ↓
Rights
 ↓
Minimum Representation
 ↓
AI
 ↓
Intent Validation
 ↓
Action Authorization
 ↓
Controlled Rehydration
 ↓
Real World
```

---

# Implementation notes (not part of the frozen blueprint)

Honest limits that apply to the sections above:

- **§15 Intent Lock, §16 Semantic Action Firewall, §18 Inference Firewall, §27 Policy
  Autopilot** need semantic judgement. Until an on-device model is in scope, CIPHER-H implements
  them as *structured, deterministic* checks (declared operations, bound references, purpose
  sets), which are enforceable and testable but narrower than "semantic".
- **§22 Revocation** is enforced for everything CIPHER-H holds: passports, capabilities,
  delegated child rights, future rehydrations. It cannot reach into a remote model that already
  saw a value — which is why §14 keeps raw values away from remote models in the first place.
