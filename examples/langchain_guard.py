"""LangChain-style integration demo: gate a payment tool with mandata.adapters.langchain.guard.

No LangChain dependency required — guard() wraps any callable with the same
signature it would wrap a @tool's func. In a real agent you wrap the tool
before handing it to the agent; here a mock "rail" stands in for the tool so
you can watch the gate decide.

    python3 examples/langchain_guard.py
"""

from mandata import Bounds, EvidenceLog, Mandate, to_minor
from mandata.adapters.langchain import guard

log = EvidenceLog()
calls = []


def pay_merchant(payee: str, amount: str) -> str:
    """The tool an agent would call — a stand-in for a real rail."""
    calls.append((payee, amount))
    return f"PAID {amount} GBP to {payee}"


mandate = Mandate(
    principal="user:alice",
    agent="agent:shopping-bot",
    bounds=Bounds(
        max_amount=to_minor("100.00", "GBP"),
        currency="GBP",
        allowed_payees=["store.example"],
        expires_in_days=30,
        velocity_limit=3,
    ),
)

safe_pay = guard(mandate, pay_merchant, evidence_log=log)

print("== agent attempts three payments ==\n")
for payee, amount in [
    ("store.example", "49.99"),  # inside bounds — the tool runs
    ("store.example", "250.00"),  # over cap — denied before dispatch
    ("evil.example", "10.00"),  # unlisted payee — denied before dispatch
]:
    print(f"pay_merchant(payee={payee!r}, amount={amount!r})")
    print("  ->", safe_pay(payee=payee, amount=amount), "\n")

print("tool invocations:", len(calls), "(only the allowed one reached the rail)")
print("evidence records:", len(log.records), "(denials are evidence too)")
print("chain verifies:", log.verify_chain())
