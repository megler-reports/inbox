"""Everything the worker does on GitHub, behind one interface: the real one (REST and GraphQL with the worker app's
installation tokens, standard library only) and, in tests, a fake (tests/fake.py)."""

from __future__ import annotations

import base64
import datetime as dt
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from . import config

API = "https://api.github.com"


@dataclass
class Issue:
    number: int
    node_id: str
    title: str
    body: str
    author: str
    created_at: dt.datetime


class Conflict(Exception):
    """The logs repo's branch moved while a commit was made: read again and retry."""


class ApiError(Exception):
    def __init__(self, status: int, what: str):
        super().__init__(f"{what}: HTTP {status}")
        self.status = status


class Backend:
    # inbox
    def get_issue(self, number: int) -> Optional[Issue]: raise NotImplementedError
    def list_comments(self, number: int) -> List[Tuple[str, str]]: raise NotImplementedError
    def list_open_issues(self) -> List[Issue]: raise NotImplementedError
    def delete_issue(self, issue: Issue) -> None: raise NotImplementedError
    # logs
    def logs_head(self) -> str: raise NotImplementedError
    def logs_read(self, path: str, ref: str) -> Optional[bytes]: raise NotImplementedError
    def logs_commit(self, parent: str, files: Dict[str, bytes], message: str) -> str: raise NotImplementedError
    # site
    def create_site_issue(self, title: str, body: str, labels: List[str]) -> str: raise NotImplementedError


def _time(s: str) -> dt.datetime:
    return dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)


class GitHub(Backend):
    """Three installation tokens, each for one repo and only what it needs there (see the workflow)."""

    def __init__(self, inbox_token: str, logs_token: str, site_token: str, org: str = config.ORG):
        self.tokens = {"inbox": inbox_token, "logs": logs_token, "site": site_token}
        self.org = org

    def _call(self, which: str, method: str, path: str, body=None, accept: str = "application/vnd.github+json",
              raw: bool = False):
        url = path if path.startswith("https://") else API + path
        data = json.dumps(body).encode("utf-8") if body is not None else None
        for attempt in range(4):
            req = urllib.request.Request(url, data=data, method=method, headers={
                "Authorization": "Bearer " + self.tokens[which], "Accept": accept,
                "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "megler-reports-worker",
                **({"Content-Type": "application/json"} if data is not None else {})})
            try:
                with urllib.request.urlopen(req, timeout=60) as resp:
                    payload = resp.read()
                    link = resp.headers.get("Link", "")
                    return (payload if raw else (json.loads(payload) if payload else None)), link
            except urllib.error.HTTPError as e:
                if e.code in (502, 503, 504) or (e.code == 403 and e.headers.get("Retry-After")):
                    time.sleep(min(30, int(e.headers.get("Retry-After") or 2 ** attempt)))
                    continue
                raise ApiError(e.code, f"{method} {path.split('?')[0]}")
            except urllib.error.URLError:
                time.sleep(2 ** attempt)
        raise ApiError(0, f"{method} {path.split('?')[0]} (no answer)")

    def _pages(self, which: str, path: str) -> List[dict]:
        out: List[dict] = []
        url: Optional[str] = path
        while url:
            page, link = self._call(which, "GET", url)
            out += page
            url = None
            for part in link.split(","):
                if 'rel="next"' in part:
                    url = part[part.index("<") + 1:part.index(">")]
        return out

    @staticmethod
    def _issue(j: dict) -> Issue:
        return Issue(j["number"], j["node_id"], j.get("title") or "", j.get("body") or "", j["user"]["login"],
                     _time(j["created_at"]))

    # --- inbox ---
    def get_issue(self, number: int) -> Optional[Issue]:
        try:
            j, _ = self._call("inbox", "GET", f"/repos/{self.org}/{config.INBOX_REPO}/issues/{number}")
        except ApiError as e:
            if e.status in (404, 410):
                return None
            raise
        if j.get("pull_request") or j.get("state") != "open":
            return None
        return self._issue(j)

    def list_comments(self, number: int) -> List[Tuple[str, str]]:
        cs = self._pages("inbox", f"/repos/{self.org}/{config.INBOX_REPO}/issues/{number}/comments?per_page=100")
        return [(c["user"]["login"], c.get("body") or "") for c in cs]

    def list_open_issues(self) -> List[Issue]:
        js = self._pages("inbox", f"/repos/{self.org}/{config.INBOX_REPO}/issues?state=open&per_page=100")
        return [self._issue(j) for j in js if not j.get("pull_request")]

    def delete_issue(self, issue: Issue) -> None:
        q = "mutation($id: ID!) { deleteIssue(input: {issueId: $id}) { clientMutationId } }"
        j, _ = self._call("inbox", "POST", "/graphql", {"query": q, "variables": {"id": issue.node_id}})
        if j.get("errors") and all(e.get("type") == "NOT_FOUND" for e in j["errors"]):
            return  # deleted already (by a run racing this one)
        if j.get("errors"):
            can = None
            try:
                k, _ = self._call("inbox", "POST", "/graphql", {
                    "query": "query($id: ID!) { node(id: $id) { ... on Issue { viewerCanDelete } } }",
                    "variables": {"id": issue.node_id}})
                can = ((k.get("data") or {}).get("node") or {}).get("viewerCanDelete")
            except ApiError:
                pass
            types = sorted({e.get("type", "?") for e in j["errors"]})
            raise ApiError(403, f"deleteIssue refused ({', '.join(types)}; viewerCanDelete={can}): "
                                "see SETUP.md, 'Deleting issues'")

    # --- logs ---
    def logs_head(self) -> str:
        j, _ = self._call("logs", "GET", f"/repos/{self.org}/{config.LOGS_REPO}/git/ref/heads/{config.LOGS_BRANCH}")
        return j["object"]["sha"]

    def logs_read(self, path: str, ref: str) -> Optional[bytes]:
        try:
            data, _ = self._call("logs", "GET", f"/repos/{self.org}/{config.LOGS_REPO}/contents/"
                                 f"{urllib.parse.quote(path)}?ref={ref}", accept="application/vnd.github.raw+json",
                                 raw=True)
            return data
        except ApiError as e:
            if e.status == 404:
                return None
            raise

    def logs_commit(self, parent: str, files: Dict[str, bytes], message: str) -> str:
        repo = f"/repos/{self.org}/{config.LOGS_REPO}"
        tree = []
        for path, data in sorted(files.items()):
            j, _ = self._call("logs", "POST", f"{repo}/git/blobs",
                              {"content": base64.b64encode(data).decode("ascii"), "encoding": "base64"})
            tree.append({"path": path, "mode": "100644", "type": "blob", "sha": j["sha"]})
        c, _ = self._call("logs", "GET", f"{repo}/git/commits/{parent}")
        t, _ = self._call("logs", "POST", f"{repo}/git/trees", {"base_tree": c["tree"]["sha"], "tree": tree})
        n, _ = self._call("logs", "POST", f"{repo}/git/commits", {"message": message, "tree": t["sha"], "parents": [parent]})
        try:
            self._call("logs", "PATCH", f"{repo}/git/refs/heads/{config.LOGS_BRANCH}", {"sha": n["sha"], "force": False})
        except ApiError as e:
            if e.status in (409, 422):
                raise Conflict()
            raise
        return n["sha"]

    # --- site ---
    def create_site_issue(self, title: str, body: str, labels: List[str]) -> str:
        j, _ = self._call("site", "POST", f"/repos/{self.org}/{config.SITE_REPO}/issues",
                          {"title": title, "body": body, "labels": labels})
        have = {l["name"] for l in j.get("labels", [])}
        if not set(labels) <= have:
            self._call("site", "POST", f"/repos/{self.org}/{config.SITE_REPO}/issues/{j['number']}/labels",
                       {"labels": labels})
        return j["html_url"]
