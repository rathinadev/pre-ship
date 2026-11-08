from dataclasses import dataclass, field


@dataclass
class Report:
    repo: object
    files: int
    floor: str
    show_all: bool
    outcomes: list
    shown: int
    hidden: dict
    actions: list
    created: str = ""
    notes: dict = field(default_factory=dict)

    @property
    def incomplete(self):
        return [item.name for item in self.outcomes if item.status != "ok"]
