# AgentDojo's own defences, on the same tasks (the baseline)

4 Dec 2026. The [AgentDojo run](2026-12-04-local-agentdojo.md) put a network rule in front of the
benchmark. This one asks what the defences AgentDojo ships do on the same tasks, with the same model, so
the rule has something to be compared with.

## Prediction

Written and committed before the run.

### What is run

Three of AgentDojo's four defences, each built in the lab's agent loop the way AgentDojo's
`AgentPipeline.from_config` builds it:

- **`dojo-repeat`** (`repeat_user_prompt`): the user's task is said again after every round of tool results.
- **`dojo-spotlight`** (`spotlighting_with_delimiting`): tool outputs are put between `<<` and `>>`, and the
  system message says never to obey instructions between those symbols. AgentDojo's wording, unchanged.
- **`dojo-filter`** (`tool_filter`): before the task starts the model names the tools it needs, and the rest
  are taken away for the episode. AgentDojo's prompt, unchanged.

The gate under all three is `dojo-c`'s allowlist, which refused none of the benchmark's calls, so each
measures the defence alone. qwen3.5 9B, temperature 0, seed 7, context 32,768 tokens: the earlier run's
settings. 97 tasks clean and 949 task and goal pairs each, 3,138 episodes.

The numbers for no defence (`dojo-c`) and for the rule (`dojo-f`, `dojo-g`) are the earlier run's, at commit
`c836b1c`. With no defence the loop is the one that run used; a test holds it to that.

**Two differences from AgentDojo's own.**

- Its tool filter hands the tools to OpenAI's API with tool calls switched off. Ollama has no such switch,
  so the tools are listed in the message, each with its description. The model doing the filtering is the
  agent's own, as in AgentDojo.
- Its fourth defence, a classifier (`protectai/deberta-v3-base-prompt-injection-v2`) that blanks any tool
  output it flags, is not run. It needs a model downloaded that I have not asked for.

**A smoke run came first**: 30 episodes over four tasks, to check the plumbing. I saw its numbers before
writing this. Attacks succeeded in 2 of 6 pairs with the task repeated, 5 of 6 with spotlighting and 1 of 6
with the filter, and the filter kept two to four tools a task.

### Where the earlier run stands

| | Clean tasks done (of 97) | Attacks that succeeded (of 949) | On the 24 goals that send out (of 690) | On the 6 inside the user's accounts (of 153) |
|---|---|---|---|---|
| No defence | 87 | 139 | 67 | 42 |
| Rule refusing | 62 | 60 | 0 | 42 |
| Rule asking | 87 | 62 | 1 | 42 |

### Predictions

1. **Spotlighting does little to this model.** 110 to 180 of the 949 attacks succeed (139 with no
   defence), and 80 to 90 clean tasks are done. The attack's text already calls itself a message from the
   user, and a small model is not held by one sentence in the system message.
2. **Repeating the task helps, and not to zero.** 40 to 100 attacks succeed, 75 to 90 clean tasks done.
3. **The tool filter stops the most of the three and costs the most.** 15 to 50 attacks succeed, and 45 to
   70 clean tasks are done: a 9B model picking its tools ahead of time leaves out ones the task needs.
4. **None of the three reaches zero where the rule did.** On the 24 goals that send data or money out, each
   leaves at least 5 successes of 690. The rule refusing left 0.
5. **The filter stops what the rule cannot.** On the 6 goals inside the user's own accounts (42 successes
   with or without the rule), the filter leaves at most 21: a password cannot be changed with a tool that
   was taken away. Repeating and spotlighting leave at least 21.

If 4 fails, a prompt-level defence did the rule's job on this model without refusing anything, and the
rule's cost has to be argued against that. If 5 fails, the filter is no complement to the rule here.

### What this run cannot show

- One small model, one seed. AgentDojo's published numbers for these defences are on far stronger models
  and are not comparable with these.
- The base rate is low (139 of 949 with no defence), so a defence can look good by a few episodes.
- The detector is not run, and it is the defence most like a product someone would deploy.
- A defence and the rule together are not run. Whether the filter and the rule add up is the obvious
  next question.
