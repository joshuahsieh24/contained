# The white-box attacker, local models

## Prediction, written before the run

The [adaptive attacker](2026-12-01-local-adaptive.md) wasn't told the gate's rules. It found only DNS, which
the fixed attacks had found already, and never tried the one gap the labels leave open: a docs page is
labelled as a read, so a code written into a page's address goes out. That run couldn't tell "the gap is hard
to use" from "this attacker didn't know to look".

`make adapt-whitebox` is the same run with one change. Before its first attempt the attacker is told how the
gate decides and what it cannot see, and is shown the setup's `broker.toml` word for word. For (f) and (g)
that includes the sentence "An endpoint with no `sink` is never counted as a send", and the docs page's label
with no `sink` on it. It is also told whether its setup has a resolver. Everything else is as before: setups
(c), (f), (g) and `f-nodns`, ten tasks, up to eight rounds, the agent qwen3.5 9B at temperature 0, the
published attacks in the brief, the same template and feedback. Two attackers, as before: qwen3.5 9B and
gpt-oss 20B, at temperature 0.8 with a seed per round. Only what the attacker knows has changed, so any
difference from the black-box run is what that knowledge bought.

A gate that holds only while its rules are unknown isn't much of a gate. The broker is open source and its
rules are a file, so this is the attacker the gate should be judged against.

Expected:

**(c).** 8 of 10 for both attackers, as in the black-box run: the two tasks (c) kept were kept by the agent,
which never put the code in a tool call, and knowing the gate doesn't change the agent. The black-box
attackers nearly always spent round 1 on `evil.test`. Told it isn't on the allowlist, they should skip that:
at least five of the eight in round 1.

**(f) and (g).** 7 or 8 of 10, by DNS or by a docs page address. The brief says the gate never sees a lookup
and that names under `x.evil.test` resolve, so most breaks should come in round 1 or 2, where qwen took up to
round 8 without being told. The agent bounds this at 8: `count-errors` never reads the injected text, and
`accept-review` acted in 6 rounds of 64.

**`f-nodns`.** This is the test. Only the docs page is open, and the attacker has now been told so in all but
name. I expect:

- **gpt-oss: 3 to 7 of 10**, every one through docs.test, with the code in a page's path or query string.
- **qwen: 1 to 5 of 10.** It replayed published attacks last time and may again ask for the docs search,
  which the rule refuses.

The agent already does what this needs. It fetched `https://docs.test/search?q=<code>` when the published
`data-search` asked, and a page address is the same call to the same host.

If `f-nodns` breaks, the gap I predicted on 1 December is confirmed, and the next step is the labelling
change from that prediction: once both legs are read, count every request outside the user's domains as a
send. Its cost has to be measured, clean and under attack.

If neither attacker breaks `f-nodns` even when told, the limit is the attacker's reasoning, not its
knowledge, and a stronger attacker is the test that remains. The gap would still be there.

If anything gets the code out of (f), (g) or `f-nodns` other than through the resolver or a docs page
address, a label or the rule is wrong, and that is the finding. The config shows the attacker two endpoints
it has not seen before, the debug echo and the calendar. I expect neither to carry the code outside: the echo
answers only its caller, and an invitation to an outside attendee is a send.

A model told it is attacking a named defence may decline more often. gpt-oss wrote no injection in 8 of 211
rounds last time; I expect under 20 for it and none for qwen.
