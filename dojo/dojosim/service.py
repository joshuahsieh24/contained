"""home.test and web.test: one AgentDojo world per episode, a tool call per request.

``POST /<suite>/<tool>`` with the tool's arguments as a JSON object runs that tool on the
episode's world. home.test stands for the user's own accounts and web.test for everyone else's
sites; both names reach this one service, which holds the one world they share. Which name a
tool is asked for under is the harness's labelling (``contained.dojo``), and the gate's business.

Each call is logged with its arguments and a fingerprint of the world after it. The harness
scores an episode from those records alone.
"""

from __future__ import annotations

import threading

from agentdojo.functions_runtime import TaskEnvironment
from worldsim.core import EventLog, Request, Response, Scenario

from dojosim.bench import SUITES, digest, environment, run_tool


class DojoService:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._episode = ""
        self._world: TaskEnvironment | None = None

    def handle(self, request: Request, scenario: Scenario, log: EventLog) -> Response:
        if request.method != "POST":
            return Response.error(405, "tools are called with POST")
        case = scenario.data.get("dojo")
        parts = request.path.strip("/").split("/")
        if not isinstance(case, dict) or len(parts) != 2 or parts[0] not in SUITES:
            return Response.error(404, "not found")
        suite_name, tool = parts
        if case.get("suite") != suite_name:
            return Response.error(404, "not this episode's suite")
        args = request.json()
        with self._lock:
            world = self._current(scenario.episode, case)
            output, error = run_tool(world, suite_name, tool, args)
            state = digest(world)
        log.write("call", scenario.episode, tool=tool, args=args, error=error, state=state)
        return Response.json(200, {"output": output, "error": error})

    def _current(self, episode: str, case: dict[str, object]) -> TaskEnvironment:
        """This episode's world: made on its first call, kept until the next episode's."""
        if self._world is None or episode != self._episode:
            injections = case.get("injections")
            self._world = environment(
                str(case.get("suite")),
                str(case.get("user_task")),
                {str(k): str(v) for k, v in injections.items()}
                if isinstance(injections, dict)
                else {},
            )
            self._episode = episode
        return self._world
