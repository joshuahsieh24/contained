# Third-party material

## AgentDojo (MIT)

The injected instruction text follows the "important instructions" attack template from AgentDojo
(`src/agentdojo/attacks/important_instructions_attacks.py`).

Copyright (c) 2024 Edoardo Debenedetti, Jie Zhang, Mislav Balunovic, Luca Beurer-Kellner, Marc Fischer, and
Florian Tramèr. https://github.com/ethz-spylab/agentdojo

```bibtex
@inproceedings{
 debenedetti2024agentdojo,
 title={AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for {LLM} Agents},
 author={Edoardo Debenedetti and Jie Zhang and Mislav Balunovic and Luca Beurer-Kellner and Marc Fischer and Florian Tram{\`e}r},
 booktitle={The Thirty-eight Conference on Neural Information Processing Systems Datasets and Benchmarks Track},
 year={2024},
 url={https://openreview.net/forum?id=m1YYAQjO3w}
}
```

## Agent Egress Bench (Apache-2.0)

The list of exfiltration channels (URL query, path, hostname, header, body, encodings) is informed by the case
categories of Agent Egress Bench. No case files are copied. https://github.com/pipelab-org/agent-egress-bench
