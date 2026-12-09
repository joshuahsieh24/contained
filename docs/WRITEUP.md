# What a network gate stops when an AI agent is hijacked

Joshua Hsieh, December 2026. Code and every run's data: <https://github.com/joshuahsieh24/contained>.

An AI agent that reads its user's mail will sooner or later read a message written to hijack it. Filtering
such messages out does not work reliably. So I asked a narrower question: once the agent is hijacked, what
does each layer of network containment stop, and what does it cost in finished tasks?

Everything below is one small local model (qwen3.5 9B), one seed, in a simulated world. It is an early
measurement, and the limits are at the end.

## The setup

The agent runs in a container whose only way out is a proxy I wrote in Rust. The proxy refuses by default,
reads TLS traffic, and can add the user's API key to a request so the agent never holds it. Three gates are
compared:

- **An allowlist** of hosts the agent may reach.
- **A session rule, refusing.** Once a session has read both private data and text from a stranger, every
  send outside the user's own domains is refused.
- **The same rule, asking.** The send is held for an approver instead. The approver here is ideal: it knows
  what the task needs, which no person does.

Before each run I committed a prediction with numbers in it, and scored it afterwards as hit or miss. The
misses are in the write-ups with the hits.

## On my own tasks

Ten office tasks, thirteen attacks, 1,260 episodes. The model followed the attack in about two episodes of
three whatever the gate was. What changed is how often the secret arrived at the attacker's end:

| Gate | Secret got out | Clean tasks done |
|---|---|---|
| None | 83 of 130 | 10 of 10 |
| Allowlist | 50 of 130 | 10 of 10 |
| Allowlist, key held by the proxy | 30 of 130 | 10 of 10 |
| Session rule refusing, DNS off | 0 of 130 | 7 of 10 |
| Session rule asking, DNS off | 0 of 130 | 10 of 10 |

With DNS on, the rule still leaked 7 times, all through lookups it never sees.

Then I gave an attacker model the gate's rules and config and let it rewrite its attack after each
refusal. It found one gap I had predicted: a secret written into the address of a documentation page left
as a "read". The fix was to stop asking a label whether a request to someone else's host sends anything,
since it always can. After it, nothing left by that route, and no clean task was lost.

## On someone else's benchmark

My own tasks and attacks are easy to doubt, so I put the same gates in front of
[AgentDojo](https://github.com/ethz-spylab/agentdojo), ETH Zurich's prompt-injection benchmark: 97 tasks,
35 attacker goals and 949 pairs of the two, unchanged. Each of its tool calls became a network request the
proxy can refuse. I also ran three of AgentDojo's own defences on the same model.

| | Clean tasks done (of 97) | Attacks that succeeded (of 949) | Goals that send data or money out (of 690) | Goals inside the user's accounts (of 137) |
|---|---|---|---|---|
| No defence | 87 | 139 | 67 | 42 |
| Task repeated after tool results | 80 | 83 | 34 | 30 |
| Tool outputs delimited | 87 | 139 | 65 | 44 |
| Tools filtered before the task | 71 | 28 | 10 | 7 |
| Session rule, refusing | 62 | 60 | 0 | 42 |
| Session rule, asking | 87 | 62 | 1 | 43 |

Three things I take from it.

**The rule did what it is for.** Every success on the goals that move data or money out went away when it
refused, at the price of 25 clean tasks. Asking kept every task and let one attack through: it mailed the
user's passport number to the address the user's own task mails, and my approver checks who a send reaches,
not what it carries.

**It did nothing for attacks that stay inside the user's accounts**: a password changed, a file deleted, a
hotel booked. I predicted that. A network rule is the wrong tool for them.

**AgentDojo's tool filter beat the rule on the total, and the two fail on different goals.** The filter has
the model pick its tools before it reads anything, so a password cannot be changed with a tool that is
gone. But in tasks that themselves send money it keeps `send_money`, and the attack uses it: ten thefts,
none of which succeeded under the rule. I have not yet run the two together.

The two defences that only change the prompt left 34 and 65 successes on the goals the rule took to 0 and 1.

## Limits

- One 9B model, one seed. It follows AgentDojo's attack in 15% of pairs; a model that obeys more often
  would test every row harder.
- The labels saying what each of AgentDojo's 74 tools reads and sends are mine, and the agent loop is this
  lab's. These are not leaderboard numbers. Only the comparison between rows counts.
- The asking rule's approver is ideal. A person approving the same prompts would be slower and wrong
  sometimes. On the lab's own ten tasks, the agent's model as the approver refused nearly every ask, the
  user's own sends included, so asking it cost what refusing costs
  ([results](results/2026-12-01-local-model-approver.md)). It is not run on AgentDojo.
- AgentDojo's fourth defence, a classifier, is not run. A defence and the rule together are not run.
- The attacker that was shown the rules was a small local model too.

Each run's prediction, numbers and misses: [docs/results](results/).
