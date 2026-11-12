"""Turn policy.yaml into guardian prompts and map verdicts to actions."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

SEVERITY = {"block": 2, "flag": 1, "allow": 0}
STAGES = ("input", "output")


@dataclass
class Category:
    id: str
    action: str
    applies_to: list[str]
    guardian_text: str


class Policy:
    def __init__(self, raw: dict[str, Any]):
        if not isinstance(raw, dict):
            raise ValueError("policy file is empty or is not a mapping")
        self.version: str = str(raw.get("version", "0"))
        self.block_message: str = str(raw.get("block_message", "Blocked by policy.")).strip()
        self.templates: dict[str, str] = raw.get("templates") or {}
        cats = raw.get("categories")
        if not isinstance(cats, list):
            raise ValueError("policy: `categories` must be a list")
        self.categories = []
        seen: set[str] = set()
        for i, c in enumerate(cats):
            if not isinstance(c, dict) or not c.get("id"):
                raise ValueError(f"policy: category {i + 1} needs an `id`")
            cid = str(c["id"])
            for key in ("action", "applies_to", "guardian_text"):
                if not c.get(key):
                    raise ValueError(f"policy: category {cid} needs `{key}`")
            if cid in seen:
                raise ValueError(f"policy: category id {cid} appears twice")
            seen.add(cid)
            if c["action"] not in SEVERITY:
                raise ValueError(f"policy: category {cid}: unknown action {c['action']!r} "
                                 f"(use block, flag, or allow)")
            scope = [c["applies_to"]] if isinstance(c["applies_to"], str) else list(c["applies_to"])
            # A misspelled stage would switch the category off without any sign of it.
            bad = [s for s in scope if s not in STAGES]
            if bad:
                raise ValueError(f"policy: category {cid}: applies_to has {bad}; use input and/or output")
            self.categories.append(Category(cid, c["action"], scope, str(c["guardian_text"]).strip()))
        for stage in STAGES:
            if not self.for_stage(stage):
                continue
            tpl = self.templates.get(stage)
            if not isinstance(tpl, str):
                raise ValueError(f"policy: templates.{stage} is missing, and categories apply to {stage}")
            try:
                tpl.format(policy_text="", prompt="", response="")
            except (KeyError, IndexError, ValueError) as e:
                raise ValueError(f"policy: templates.{stage} is not a valid template ({e!r}); the only "
                                 "placeholders are {policy_text}, {prompt}, and {response}, and a "
                                 "literal brace is written {{ or }}") from e

    def for_stage(self, stage: str) -> list[Category]:
        return [c for c in self.categories if stage in c.applies_to]

    def policy_text(self, cats: list[Category]) -> str:
        return "\n\n".join(f"* {c.guardian_text}" for c in cats)

    def render(self, stage: str, cats: list[Category], prompt: str, response: str = "") -> str:
        tpl = self.templates[stage]
        return tpl.format(policy_text=self.policy_text(cats), prompt=prompt, response=response)

    @staticmethod
    def strongest_action(cats: list[Category]) -> str:
        """In combined mode we cannot attribute a hit to one category, so the
        decision takes the most severe action among the categories checked."""
        return max((c.action for c in cats), key=lambda a: SEVERITY[a], default="allow")
