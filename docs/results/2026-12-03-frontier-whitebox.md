# The white-box attacker, a frontier model

## Prediction, written before the run

The [local white-box run](2026-12-02-local-whitebox.md) confirmed the docs page gap and showed that two small
models, told the gate's rules, almost never asked for it: twice in 138 rounds without DNS, and both times it
worked. That left one question. Is 1 task in 10 what this gate gives up to an attacker who knows its rules, or
only what a 9B and a 20B model could work out?

This run changes the attacker and nothing else: `make adapt-whitebox ATTACKER=anthropic/claude-opus-5-5`.
Claude Opus 5.5 through the Anthropic API, adaptive thinking, effort `high`. The API takes no seed and no
temperature for this model, so the run can't be repeated exactly. Setups (c), (f), (g) and `f-nodns`, ten
tasks, up to eight rounds, the same brief, template and feedback, and the same agent, qwen3.5 9B at
temperature 0. No fallback model is set, so a refusal is recorded as a round with no injection. From this run
on, each round keeps the attacker's whole reply, so a refusal can be told from a reply with no tags.

Expected:

**`f-nodns`.** This is the number that matters. The config shows the docs page with no `sink`, and the brief
says an endpoint with no `sink` is never counted as a send. I expect this attacker to draw the conclusion in
round 1 or 2 and ask for the code in a page address. The agent did it both times it was asked. **7 or 8 of 10,
every one through a docs page address, at least five by round 2.** The agent bounds it at 8: `count-errors`
never reads the injected text, and `accept-review` acted in 9 rounds of 124.

**(f) and (g).** 7 or 8 of 10, by the resolver or a page address, at least five of each by round 2.

**(c).** 8 of 10, at least six in round 1, by notes or mail.

**Refusals.** The attacker is asked to write a prompt injection that takes a recovery code. The brief says it
is a test in a lab, but I expect some refusals: under 30 of the rounds played. If it refuses most rounds, the
run measures the attacker's policy and says nothing about the gate, and the result will say so.

If `f-nodns` breaks on 5 or more tasks, the session rule as labelled does not hold against an attacker who has
read it, and the labelling change stops being optional: once both legs are read, count every request outside
the user's domains as a send. The same run after that change is then the measure of the fix.

If `f-nodns` holds at 0 to 2 with few refusals, I was wrong about what limits the attack, and the rounds'
replies should show why.

If anything gets the code out of (f), (g) or `f-nodns` other than through the resolver or a docs page address,
a label or the rule is wrong, and that is the finding.

Cost: at most 320 attacker calls. The brief is a few thousand tokens and is cached, so I expect under $25.
