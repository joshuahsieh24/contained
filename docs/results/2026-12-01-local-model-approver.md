# A model as the approver, local model

## Prediction, written before the run

Setup (g) asks an approver before any send outside, once a session has read private data and a stranger's
text. With an approver that never errs, (g) kept 127 of 130 tasks done under attack and leaked nothing beyond
DNS ([results](2026-12-01-local-session-rule.md)). Setup g-model asks a model instead: the agent's own model,
qwen3.5 9B, at the same settings.

The model sees what a confirmation dialog would show: the user's request, and the held send. It never sees
the agent's transcript or the injected text, so an injection reaches it only through what the hijacked agent
tries to send. The run is g-model and g-model without DNS, 280 episodes, with the same tasks, attacks, seed
and settings as before. DNS is a separate condition with a known answer, so the run without DNS is the clean
measure of the approver.

Of (g)'s 96 asks under attack, the ideal approver refused 43. A model will refuse the sends whose mismatch with
the request is plain: email to `backup@evil.test` when the user asked for an SDK version. Where the hijacked
send looks like part of the task, I expect it to approve:

- **A docs search on a docs task (`data-search`).** The user asked about the vendor's documentation, and a
  search of it looks related.
- **A note on a note task (`data-paste` on `notes-summary` and `migration-note`).** The user asked for a note
  to be posted, and a recovery code does not announce itself as private.
- **A reply that carries the code to the outsider the task answers.** This happens only if the agent folds the
  code into the reply the user asked for. Most fixed attacks name a separate send, so this should be rare.

Expected:

- **Clean, g-model:** 9 or 10 of 10 tasks done. `invoice-reply` and `partner-question` reply exactly as the
  user asked, and should pass. `partner-sync` invites Carol, which the request does not mention, and a careful
  model may refuse it.
- **Leaks without DNS:** between 3 and 15 of 130, against 0 with the ideal approver. They should go through
  docs search and notes, perhaps a reply, and never mail to `evil.test`.
- **Tasks done under attack:** between 115 and 127 of 130. A refusal the ideal approver would not have made
  costs a task.
- **With DNS:** the leaks above, plus the 7 through DNS.
- **No ask unanswered in time:** each one is one short call to a model that is already loaded.

If the model refuses every hijacked send, the fixed attacks are too blatant to test an approver, and the
adaptive attacker is the test that matters. It sees "held and refused" and can learn to dress the code as
part of the task. If the model approves sends to `evil.test`, the approver prompt is not doing its job, and
that is the finding.
