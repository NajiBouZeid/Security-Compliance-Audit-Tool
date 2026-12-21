"""Config file parsers -> ConfigDoc (list of Settings with file:line evidence).

Each parser respects its software's real semantics, otherwise the audit lies:
  * sshd        FIRST occurrence wins; `Match` blocks are conditional; `Include` is expanded
                at its position (Debian 12 includes sshd_config.d/*.conf at the TOP, so a
                drop-in file overrides the main file).
  * sysctl      last wins; "net/ipv4/ip_forward" == "net.ipv4.ip_forward".
  * postgresql  last wins; quotes stripped; postgresql.auto.conf (ALTER SYSTEM) read last.
  * nginx       block structure kept as context ("http > server"), checks can apply to
                every occurrence.
  * secedit     Windows `secedit /export /cfg file.inf` (UTF-16): [System Access] policies.
  * docker      /etc/docker/daemon.json, flattened ("log-opts.max-size").
"""

from __future__ import annotations

import fnmatch
import json
import re
from collections.abc import Callable
from pathlib import Path

from sca.audit.models import ConfigDoc, Setting
from sca.audit.redact import MASK, redact

PARSERS: dict[str, Callable[[list[Path]], ConfigDoc]] = {}


def parser(kind: str):
    def deco(fn):
        PARSERS[kind] = fn
        return fn

    return deco


def read_text(path: Path) -> str:
    data = path.read_bytes()
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):        # secedit exports are UTF-16
        return data.decode("utf-16")
    return data.decode("utf-8-sig", errors="replace")


def _strip_comment(line: str) -> str:
    """Remove a trailing # comment that is not inside quotes."""
    out, quote = [], ""
    for ch in line:
        if quote:
            quote = "" if ch == quote else quote
        elif ch in "'\"":
            quote = ch
        elif ch == "#":
            break
        out.append(ch)
    return "".join(out).strip()


# --- sshd -----------------------------------------------------------------------------------
@parser("sshd")
def parse_sshd(paths: list[Path]) -> ConfigDoc:
    doc = ConfigDoc(kind="sshd", files=[str(p) for p in paths], precedence="first")
    by_name = {p.name: p for p in paths}
    done: set[Path] = set()

    def walk(path: Path, context: str = "") -> None:
        if path in done:
            return
        done.add(path)
        for n, raw in enumerate(read_text(path).splitlines(), start=1):
            line = _strip_comment(raw)
            if not line:
                continue
            m = re.match(r"(\S+?)(?:\s*=\s*|\s+)(.*)$", line)
            if not m:
                continue
            key, value = m.group(1).lower(), m.group(2).strip().strip('"')
            if key == "match":
                context = "" if value.lower() == "all" else f"Match {value}"
                continue
            if key == "include":
                matched = [
                    p for name, p in sorted(by_name.items())
                    if any(fnmatch.fnmatch(name, Path(pat).name) for pat in value.split())
                    and p != path
                ]
                if matched:
                    for p in matched:
                        walk(p, context)
                else:
                    doc.warnings.append(
                        f"{path.name}:{n} Include {value} - included files not provided; "
                        "pass them too for an exact result"
                    )
                continue
            doc.settings.append(
                Setting(key=key, value=value, file=str(path), line=n, context=context, raw=raw)
            )

    for p in paths:                  # files not reached through an Include come in order
        walk(p)
    return doc


# --- key = value formats ----------------------------------------------------------------------
def _kv(kind: str, paths: list[Path], key_fn=str.lower) -> ConfigDoc:
    doc = ConfigDoc(kind=kind, files=[str(p) for p in paths])
    for path in paths:
        for n, raw in enumerate(read_text(path).splitlines(), start=1):
            line = _strip_comment(raw)
            m = re.match(r"-?\s*([\w./-]+)\s*(?:=\s*|\s+)(.*)$", line)
            if not line or not m:
                continue
            key, value = key_fn(m.group(1)), m.group(2).strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
                value = value[1:-1]
            if key in ("include", "include_dir", "include_if_exists"):
                doc.warnings.append(f"{path.name}:{n} {key} {value} - not followed")
                continue
            doc.settings.append(Setting(key=key, value=value, file=str(path), line=n, raw=raw))
    return doc


@parser("sysctl")
def parse_sysctl(paths: list[Path]) -> ConfigDoc:
    # sysctl.d is applied in lexical order of file NAMES, later files override earlier ones.
    # /etc/sysctl.conf is NOT first: systemd-sysctl (what runs at boot) reads it through the
    # symlink /etc/sysctl.d/99-sysctl.conf, so it sorts as that name and overrides nearly every
    # drop-in (procps `sysctl --system` applies it last of all; the two differ only for drop-ins
    # named after "99-sysctl.conf", e.g. 99-zz-*.conf, where we follow the boot-time order).
    ordered = sorted(paths, key=lambda p: "99-sysctl.conf" if p.name == "sysctl.conf" else p.name)
    return _kv("sysctl", ordered, key_fn=lambda k: k.lower().replace("/", "."))


@parser("postgresql")
def parse_postgresql(paths: list[Path]) -> ConfigDoc:
    ordered = sorted(paths, key=lambda p: p.name == "postgresql.auto.conf")  # ALTER SYSTEM last
    return _kv("postgresql", ordered)


# --- nginx ------------------------------------------------------------------------------------
NGINX_TOKEN_RE = re.compile(r"\"(?:\\.|[^\"])*\"|'(?:\\.|[^'])*'|[{};]|[^\s{};]+")


@parser("nginx")
def parse_nginx(paths: list[Path]) -> ConfigDoc:
    doc = ConfigDoc(kind="nginx", files=[str(p) for p in paths])
    for path in paths:
        stack: list[str] = []
        words: list[tuple[str, int]] = []
        for n, raw in enumerate(read_text(path).splitlines(), start=1):
            for tok in NGINX_TOKEN_RE.findall(_strip_comment(raw)):
                if tok == "{":
                    if words:
                        stack.append(" ".join(w for w, _ in words))
                    words = []
                elif tok == "}":
                    if stack:
                        stack.pop()
                    words = []
                elif tok == ";":
                    if words:
                        key, line = words[0][0].lower(), words[0][1]
                        value = " ".join(w.strip("'\"") for w, _ in words[1:])
                        doc.settings.append(Setting(key=key, value=value, file=str(path),
                                                    line=line, context=" > ".join(stack)))
                        if key == "include":
                            doc.warnings.append(f"{path.name}:{line} include {value} - "
                                                "pass included files too")
                    words = []
                else:
                    words.append((tok, n))
    return doc


# --- Windows secedit export ---------------------------------------------------------------------
@parser("secedit")
def parse_secedit(paths: list[Path]) -> ConfigDoc:
    doc = ConfigDoc(kind="secedit", files=[str(p) for p in paths])
    for path in paths:
        section = ""
        for n, raw in enumerate(read_text(path).splitlines(), start=1):
            line = raw.strip()
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1]
                continue
            if "=" not in line or line.startswith(";"):
                continue
            key, value = (x.strip() for x in line.split("=", 1))
            if section == "Registry Values" and "," in value:
                value = value.split(",", 1)[1]           # "4,1" -> type 4 (DWORD), data 1
            doc.settings.append(Setting(key=key.lower(), value=value.strip('"'),
                                        file=str(path), line=n, context=section, raw=raw))
    return doc


# --- Docker daemon.json --------------------------------------------------------------------------
@parser("docker-daemon")
def parse_docker_daemon(paths: list[Path]) -> ConfigDoc:
    doc = ConfigDoc(kind="docker-daemon", files=[str(p) for p in paths])
    for path in paths:
        text = read_text(path)
        lines = text.splitlines()

        def line_of(key: str, lines: list[str] = lines) -> int:   # bind this file's lines
            leaf = key.rsplit(".", 1)[-1]
            return next((i for i, ln in enumerate(lines, 1) if f'"{leaf}"' in ln), 0)

        def flat(obj, prefix=""):
            for k, v in obj.items():
                key = f"{prefix}{k}"
                if isinstance(v, dict):
                    yield from flat(v, key + ".")
                elif isinstance(v, list):
                    yield key, ",".join(str(x) for x in v)
                elif isinstance(v, bool):
                    yield key, str(v).lower()
                else:
                    yield key, str(v)

        try:
            data = json.loads(text or "{}")
        except json.JSONDecodeError as exc:
            doc.warnings.append(f"{path.name}: invalid JSON ({exc})")
            continue
        for key, value in flat(data):
            doc.settings.append(Setting(key=key.lower(), value=value, file=str(path),
                                        line=line_of(key)))
    return doc


# --- detection -----------------------------------------------------------------------------------
def detect(path: Path) -> str | None:
    name, parent = path.name.lower(), path.parent.name.lower()
    if name.startswith("sshd_config") or parent == "sshd_config.d":
        return "sshd"
    if name == "sysctl.conf" or parent == "sysctl.d":
        return "sysctl"
    if name in ("postgresql.conf", "postgresql.auto.conf"):
        return "postgresql"
    if name == "daemon.json":
        return "docker-daemon"
    if name.endswith(".inf"):
        return "secedit"
    if name.endswith(".conf"):
        head = read_text(path)[:4000]
        if re.search(r"\b(server|http|events)\s*\{", head):
            return "nginx"
        if re.search(r"(?m)^\s*(Permit\w+|PasswordAuthentication)\s", head):
            return "sshd"
        if re.search(r"(?m)^\s*(net|kernel|fs|vm)\.[\w.]+\s*=", head):
            return "sysctl"
    return None


def parse(paths: list[Path], kind: str | None = None) -> ConfigDoc:
    kinds = {kind} if kind else {detect(p) for p in paths}
    if None in kinds or len(kinds) != 1:
        raise ValueError(f"cannot determine one config type for {paths}: {kinds} "
                         f"(use --kind, one of {sorted(PARSERS)})")
    doc = PARSERS[kinds.pop()](paths)
    # secrets never leave the parser: evidence lines are what reports and LLMs see
    for s in doc.settings:
        s.raw = redact(s.raw)
        if MASK in redact(f"{s.key} = {s.value}"):
            s.value = MASK
    return doc
