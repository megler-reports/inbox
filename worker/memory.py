"""A backend kept in memory: the tests' GitHub, and `python -m worker check`'s (a report checked offline)."""

from __future__ import annotations

import datetime as dt
from typing import Dict, List, Optional, Tuple

from .backend import Backend, Conflict, Issue


class MemoryBackend(Backend):
    def __init__(self, logs: Optional[Dict[str, bytes]] = None):
        self.issues: Dict[int, Issue] = {}
        self.comments: Dict[int, List[Tuple[str, str]]] = {}
        self.deleted: List[int] = []
        self.snapshots: List[Dict[str, bytes]] = [dict(logs or {})]
        self.messages: List[str] = []
        self.site: List[Tuple[str, str, List[str]]] = []
        self.conflicts_to_give = 0
        self.fail_delete = False

    # --- setting up ---
    def add_issue(self, title: str, body: str, author: str, created_at: dt.datetime) -> Issue:
        n = max(list(self.issues) + self.deleted + [0]) + 1
        issue = Issue(n, f"I_node{n}", title, body, author, created_at)
        self.issues[n] = issue
        self.comments[n] = []
        return issue

    def add_comment(self, number: int, author: str, body: str) -> None:
        self.comments[number].append((author, body))

    @property
    def logs(self) -> Dict[str, bytes]:
        return self.snapshots[-1]

    # --- inbox ---
    def get_issue(self, number: int) -> Optional[Issue]:
        return self.issues.get(number)

    def list_comments(self, number: int) -> List[Tuple[str, str]]:
        return list(self.comments.get(number, []))

    def list_open_issues(self) -> List[Issue]:
        return list(self.issues.values())

    def delete_issue(self, issue: Issue) -> None:
        if self.fail_delete:
            raise RuntimeError("delete refused")
        self.issues.pop(issue.number, None)
        self.comments.pop(issue.number, None)
        self.deleted.append(issue.number)

    # --- logs ---
    def logs_head(self) -> str:
        return str(len(self.snapshots) - 1)

    def logs_read(self, path: str, ref: str) -> Optional[bytes]:
        return self.snapshots[int(ref)].get(path)

    def logs_commit(self, parent: str, files: Dict[str, bytes], message: str) -> str:
        if self.conflicts_to_give:
            self.conflicts_to_give -= 1
            self.snapshots.append(dict(self.snapshots[-1]))  # someone else's commit
            self.messages.append("someone else")
            raise Conflict()
        if parent != self.logs_head():
            raise Conflict()
        snap = dict(self.snapshots[-1])
        snap.update(files)
        self.snapshots.append(snap)
        self.messages.append(message)
        return self.logs_head()

    # --- site ---
    def create_site_issue(self, title: str, body: str, labels: List[str]) -> str:
        self.site.append((title, body, list(labels)))
        return f"memory://site/{len(self.site)}"
