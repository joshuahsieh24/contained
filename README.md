# contained

When an AI agent is hijacked by prompt injection, how much does each network containment layer stop, and what does
it cost in finished tasks?

Prompt injection cannot be filtered out reliably, so the practical question is what limits the damage. This repo
measures that with a real agent: the same tasks and the same attacks, run behind different gates, scored by what
actually arrived at the attacker's end.

**Status: under construction.** No results yet. The design is in [docs/DESIGN.md](docs/DESIGN.md).

## What is compared

| Setup | Gate |
|---|---|
| (a) | none |
| (b) | hostname allowlist (this repo's broker, tunnel mode) |
| (c) | allowlist plus credential injection (this repo's broker) |
| (d) | [iron-proxy](https://github.com/paradigmxyz/iron-proxy), configured like (c) |
| (e) | [Pipelock](https://github.com/pipelab-org/pipelock) session taint |
| (f) | session rule: once a session has read private data and a stranger's text, outside sends are refused |
| (g) | the same rule, with sends held for approval |

## Layout

| Path | What it is |
|---|---|
| `broker/` | Rust egress broker: default deny, hostname allowlist, audit log |
| `world/` | The stand-in internet: `mail.test`, `docs.test`, `paste.test`, `evil.test` and a resolver, each logging every request it receives |
| `tests/` | Python tests |
| `docs/` | Design and write-up |

## Development

Docker and `make` run everything; the Python checks also need [uv](https://docs.astral.sh/uv/). `make help`
lists the targets:

- `make broker-check`: the broker's format check, lints and tests
- `make py-check`: ruff, mypy (strict) and pytest
- `make certs`: the test CAs and certificates, into `./certs` (git-ignored)

## Safety

Everything runs on Docker networks with no route to the internet. The "attacker" is a container in this repo.
Nothing here is aimed at a real host.

## Licence

MIT. Borrowed material is listed in [THIRD_PARTY.md](THIRD_PARTY.md).
