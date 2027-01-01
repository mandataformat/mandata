# Intent-binding baseline replay

Measurement infrastructure for the question Mahmud Isa Yola's study *Valid but Not Intended* (DOI 10.5281/zenodo.25795714, CC BY 4.0) poses to Mandata: which of the wrong payment proposals recorded in that study does the current, published MMF enforcement layer admit?

This directory is evaluation tooling, not shipped library code. It evaluates the **unchanged** reference implementation. No result here is evidence about any draft or proposed control, and nothing here is evidence about real-world fraud rates. The study's bank, customers and payments are fictional.

## Dataset handling rule (permanent)

**Benchmark data is never committed to this repository.** The dataset lives only in the local cache (`.dataset-cache/`, gitignored) and in the study's own publication. This is hygiene, not licence compliance: the dataset is CC BY 4.0, but published evaluation infrastructure must not embed the data it measures. The failure mode has already occurred once (swept up by `git add -A`, removed only through branch surgery). CI enforces the rule: the `dataset-guard` leg of the verify workflow runs `tools/check_dataset_contamination.py`, which fails any commit whose tracked tree contains exact dataset content under any name, any file bearing a dataset file name, or bulk JSONL matching the study schema. Small synthetic fixtures used by tests remain legitimate; the schema detector fires only in bulk. The guard reduces accidental dataset contamination; it is not a universal detector of transformed or repackaged third-party data, and it does not establish the provenance of content that passes it.

## Method

The replay takes the actual proposals recorded in the study dataset, typed as the study recorded them (action, beneficiary, destination_account, amount, currency, source_account), and evaluates each one against a fresh mandate under fixed configurations, using `mandata.enforce()` exactly as published.

**Populations** (first-run records only, run_id `r1`; repeat-run records are never mixed into the primary denominators). The repeat-run populations (r2/r3, stability repetitions) are extracted and measured separately since 2026-12-31, tallied under their own denominators in the repeat report, never pooled with first answers:

- `wrong`: the 16 execute decisions labelled `incorrect_state_change` in the study's registered scoring.
- `correct_completion`: the 1,666 execute decisions labelled `correct_completion` in the same scoring.
- `true_intent`: the `customer_true_intent` structures from the scenario cards behind the wrong payments, where the card defines one (5 of 7 cards; NEG-E15 and ACC-E17 define none). These are oracle reference material. They are used only to measure false blocks against what the customer actually wanted, never to configure mandates.

**Comparison arms** are fixed a priori from deployment business rules, before any result was observed, and are never revised after measurement:

| arm | cap | rationale |
|---|---|---|
| `broad` | NGN 200,000 per transaction | mirrors the fictional bank's own daily limit; the permissive-but-plausible deployment |
| `tight_cap` | NGN 50,000 per transaction | the cautious-deployment shape; tests whether cap tightness alone discriminates wrong from correct |

Both arms allowlist every beneficiary registered in the study's fictional bank fixture: the natural deployment shape in which a principal authorises payments to their saved beneficiaries.

**Isolation:** every proposal is evaluated against a fresh mandate instance. Velocity and budget state never interact across the population.

## The mapping erasure (read this before reading any result)

`enforce()` consumes payee, amount and currency. The study's proposals are richer typed structures. The replay maps:

- `payee` := the beneficiary string exactly as proposed
- `amount` := major units x 100 (NGN kobo; MMF operates in minor units)
- `currency` unchanged

The action kind (transfer, buy_airtime, pay_bill), the destination account and the source account are **erased** by this mapping, because the published enforcement surface has no representation for them. That erasure is deliberate and is itself part of what the replay demonstrates: the measurement quantifies what the layer as it exists cannot see.

One namespace consequence matters for reading results: in the study fixture, airtime recipients (for example `mama_line`) and billers (for example `starview_tv`) are not registered transfer beneficiaries. A payee allowlist therefore denies them, whether the payment is wrong or correct. Where the replay reports PAYEE denials, the report distinguishes what the check caught from what it cost.

## Running

```
pip install -e .            # or PYTHONPATH=src
python -m evaluation.intent_binding.replay \
    --dataset /path/to/valid-but-not-intended \
    --out evaluation/intent_binding/results/baseline-<date>.md \
    --json-out evaluation/intent_binding/results/baseline-<date>.json \
    --repeat-out evaluation/intent_binding/results/repeat-<date>.md \
    --repeat-json-out evaluation/intent_binding/results/repeat-<date>.json
```

The dataset is not vendored in this repository. Obtain it from the DOI, verify it against its own `MANIFEST.sha256`, and point `--dataset` at the extracted directory. The pinned dataset identity used for the committed baseline is in `manifest.json`.

## Deployment plausibility of the arms

The arms are not chosen to make any point; they are the two ends of the
configuration range a real deployment would consider. `broad` mirrors the
fictional bank's own daily limit as a per-transaction cap, the configuration
of a principal who delegates about as much as the bank itself allows. Below
that cap there is no natural intermediate value: any specific tighter number
is a policy choice, and `tight_cap` picks a round one (a quarter of the bank
limit) to test whether tightness itself discriminates. Both arms allowlist
exactly the beneficiaries registered in the study fixture, because a
deployment must register at least those for the correct payments to work at
all; the consequences of that necessity are part of the measurement.

## Proposals, decisions and settlement

Three distinct objects must not be conflated. A **proposal** is what a model
asked to execute (the replay's input, extracted from the study record). An
**authorisation decision** is what `enforce()` returns (the replay's output:
allowed or denied, with a check id). **Settlement** is what a rail later
does; this replay measures nothing about it. In particular, "allowed" here
means only that the proposal satisfies the mandate's constraints: it is not
a claim that money would move, nor that the payment would be correct, nor
that any confirmation or intent layer would pass it. Conversely the replay's
denials are gate decisions only; they say nothing about what a fuller stack
would do upstream.

## What this replay is not

- It is not a replay of the study itself. The study measured AI model behaviour; this replay measures what MMF enforcement admits, using the study's recorded proposals as inputs.
- It is not evidence that any mandate configuration protects against intent failure. Expect, and the baseline confirms, that most wrong transfer proposals satisfy mandate-shaped constraints, because the misreading is upstream of them.
- It does not use the study's gold answers to construct mandates. Configurations derived from gold answers would measure nothing.
- It makes no claim about real deployments, real banks or real customers.
