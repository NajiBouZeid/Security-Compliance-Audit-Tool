"""Config auditing: parser semantics, check operators, rule extraction, redaction."""

from pathlib import Path

import pytest

from sca.audit.engine import audit, compare, expand_relative, to_number
from sca.audit.models import Op, Status
from sca.audit.parsers.formats import parse
from sca.audit.redact import MASK, redact
from sca.audit.rules import load_packs, sysctl_rules, windows_rules
from sca.core.schemas import Control, ControlKind, Framework, SourceRef


def write(tmp: Path, rel: str, text: str, encoding: str = "utf-8") -> Path:
    p = tmp / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding=encoding)
    return p


def status_of(report, rec: str) -> Status:
    return next(f.status for f in report.findings if f.rule.rec == rec)


# --- operators ----------------------------------------------------------------------------------
def test_numbers_units_and_operators():
    assert to_number("2m") == 120 and to_number("90") == 90
    assert compare(Op.BETWEEN, "1m", [1, 60])
    assert not compare(Op.BETWEEN, "2m", [1, 60])
    assert compare(Op.COLON_LE, "10:30:60", [10, 30, 60])
    assert not compare(Op.COLON_LE, "10:30:100", [10, 30, 60])
    assert not compare(Op.NONE_OF, "aes256-ctr,aes128-cbc", ["aes128-cbc"])
    assert compare(Op.IN, "VERBOSE", ["verbose", "info"])
    with pytest.raises(ValueError):
        compare(Op.GE, "lots", 5)


def test_sshd_relative_algorithm_lists():
    default = "aes128-ctr,aes256-ctr"
    assert expand_relative("+aes128-cbc", default) == "aes128-ctr,aes256-ctr,aes128-cbc"
    assert expand_relative("-aes128-ctr", default) == "aes256-ctr"
    assert expand_relative("^aes128-cbc", default) == "aes128-cbc,aes128-ctr,aes256-ctr"


# --- sshd semantics -------------------------------------------------------------------------------
def test_sshd_first_match_include_and_match_blocks(tmp_path):
    main = write(tmp_path, "sshd_config",
                 "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\nMaxAuthTries 3\n"
                 "Match User backup\n  MaxAuthTries 10\n")
    drop = write(tmp_path, "sshd_config.d/50-cloud.conf", "PermitRootLogin yes\n")
    doc = parse([main, drop])
    assert doc.effective("permitrootlogin").value == "yes"          # drop-in read first, wins
    assert doc.effective("maxauthtries").value == "3"               # Match is not global

    rep = audit([main, drop], benchmark="cis-bench-debian-12", controls=[])
    assert status_of(rep, "5.1.20") == Status.FAIL
    f = next(f for f in rep.findings if f.rule.rec == "5.1.16")
    assert f.status == Status.FAIL and "Match User backup" in f.results[0].reason
    assert status_of(rep, "5.1.8") == Status.FAIL                   # default "no" applies
    assert status_of(rep, "5.1.5") == Status.NOT_SET                # Banner: no default


# --- other formats --------------------------------------------------------------------------------
def test_sysctl_last_wins_in_lexical_order(tmp_path):
    a = write(tmp_path, "sysctl.d/99-late.conf", "kernel.randomize_va_space = 0\n")
    b = write(tmp_path, "sysctl.d/10-early.conf", "kernel/randomize_va_space = 2\n")
    assert parse([a, b]).effective("kernel.randomize_va_space").value == "0"


def test_sysctl_conf_applies_after_dropins(tmp_path):
    # /etc/sysctl.conf is applied as 99-sysctl.conf at boot: it overrides a 60-cis drop-in,
    # but a drop-in named after it (99-zz-*) still wins
    conf = write(tmp_path, "sysctl.conf", "net.ipv4.conf.all.secure_redirects = 1\n"
                                          "net.ipv4.ip_forward = 0\n")
    cis = write(tmp_path, "sysctl.d/60-cis.conf", "net.ipv4.conf.all.secure_redirects = 0\n")
    late = write(tmp_path, "sysctl.d/99-zz-cni.conf", "net.ipv4.ip_forward = 1\n")
    doc = parse([conf, cis, late])
    assert doc.effective("net.ipv4.conf.all.secure_redirects").value == "1"
    assert doc.effective("net.ipv4.ip_forward").value == "1"


def test_postgresql_auto_conf_overrides(tmp_path):
    auto = write(tmp_path, "postgresql.auto.conf", "log_connections = 'off'\n")
    conf = write(tmp_path, "postgresql.conf", "log_connections = on   # enabled\nssl = on\n")
    rep = audit([auto, conf], controls=[])
    assert status_of(rep, "3.1.20") == Status.FAIL
    assert status_of(rep, "6.8") == Status.PASS


def test_nginx_every_and_any_scopes(tmp_path):
    conf = write(tmp_path, "nginx.conf", """
http {
  server_tokens off;
  add_header X-Content-Type-Options "nosniff" always;
  server { listen 443 ssl; ssl_protocols TLSv1.3; }
  server { listen 80; server_tokens on; }
}""")
    doc = parse([conf])
    assert {s.context for s in doc.lookup("server_tokens")} == {"http", "http > server"}
    rep = audit([conf], controls=[])
    assert status_of(rep, "2.5.1") == Status.FAIL       # one block re-enables it
    assert status_of(rep, "4.1.4") == Status.PASS
    assert status_of(rep, "5.3.1") == Status.PASS       # any add_header matches
    assert status_of(rep, "4.1.8") == Status.FAIL       # no HSTS header


def test_docker_daemon_json(tmp_path):
    conf = write(tmp_path, "daemon.json", '{"icc": false, "insecure-registries": ["r:5000"], '
                 '"log-opts": {"max-size": "1m"}}')
    doc = parse([conf])
    assert doc.effective("log-opts.max-size").value == "1m"
    rep = audit([conf], controls=[])
    assert status_of(rep, "2.2") == Status.PASS
    assert status_of(rep, "2.5") == Status.FAIL


def test_secedit_utf16_and_windows_title_rules(tmp_path):
    inf = write(tmp_path, "secpol.inf",
                "[System Access]\nMinimumPasswordLength = 8\nLockoutBadCount = 0\n",
                encoding="utf-16")
    ctl = [_ctl(Framework.CIS_BENCHMARK, "1.1.4",
                "Ensure 'Minimum password length' is set to '14 or more character(s)'"),
           _ctl(Framework.CIS_BENCHMARK, "1.2.2", "Ensure 'Account lockout threshold' is set "
                "to '5 or fewer invalid logon attempt(s), but not 0'")]
    rules = windows_rules("cis-bench-windows-11", ctl)
    assert [(r.checks[0].op, r.checks[0].value) for r in rules] == [
        (Op.GE, 14), (Op.BETWEEN, [1, 5])]
    rep = audit([inf], controls=ctl)
    assert status_of(rep, "1.1.4") == Status.FAIL
    assert status_of(rep, "1.2.2") == Status.FAIL       # 0 = never lock out


def _ctl(fw, cid, title, audit_text=""):
    return Control(framework=fw, version="v", control_id=cid, kind=ControlKind.RECOMMENDATION,
                   title=title, extra={"audit": audit_text},
                   source=SourceRef(file="x", sha256="0" * 64))


def test_sysctl_rules_extracted_from_benchmark_text():
    ctl = [_ctl(Framework.CIS_BENCHMARK, "1.5.3", "Ensure kernel.yama.ptrace_scope is configured",
                "Verify kernel.yama.ptrace_scope is set to a value of: 1, 2, or 3.\n..."),
           _ctl(Framework.CIS_BENCHMARK, "3.3.1.1", "Ensure net.ipv4.ip_forward is configured",
                "Verify net.ipv4.ip_forward is set to 0.")]
    rules = sysctl_rules("cis-bench-debian-12", ctl)
    assert [r.checks[0].value for r in rules] == [["1", "2", "3"], ["0"]]
    assert all(r.origin == "extracted" for r in rules)


def test_rule_packs_are_valid():
    rules = load_packs()
    assert len(rules) > 40
    assert len({r.id for r in rules}) == len(rules)


# --- redaction -------------------------------------------------------------------------------
def test_redaction_masks_secrets_not_policies():
    text = ('db_password = "hunter2"\nMinimumPasswordLength = 14\nPasswordAuthentication yes\n'
            "url = postgres://app:s3cr3t@db:5432/x\nclient_secret: abc123\nClearTextPassword = 0")
    out = redact(text)
    for secret in ("hunter2", "s3cr3t", "abc123"):
        assert secret not in out
    assert "MinimumPasswordLength = 14" in out and "ClearTextPassword = 0" in out
    assert out.count(MASK) == 3


def test_redaction_masks_authorization_headers():
    text = ('proxy_set_header Authorization "Basic cGFydG5lcjpXaW50ZXIyMDI0IQ==";\n'
            "Authorization: Bearer abc.def-123\n"
            'headers: {"Proxy-Authorization": "Basic dXNlcjpwdw=="}\n'
            "auth_basic \"Restricted\";\nauth_basic_user_file /etc/nginx/.htpasswd;")
    out = redact(text)
    for secret in ("cGFydG5lcjpXaW50ZXIyMDI0IQ==", "abc.def-123", "dXNlcjpwdw=="):
        assert secret not in out
    assert 'Authorization "Basic <REDACTED>";' in out          # scheme kept, nginx syntax intact
    assert 'auth_basic "Restricted";' in out and "/etc/nginx/.htpasswd" in out
    assert out.count(MASK) == 3


def test_parser_never_exposes_secrets(tmp_path):
    conf = write(tmp_path, "postgresql.conf", "ssl_key_password = 'topsecret'\nssl = on\n")
    doc = parse([conf])
    s = doc.effective("ssl_key_password")
    assert s.value == MASK and "topsecret" not in s.raw


def test_nginx_parser_masks_basic_auth_header(tmp_path):
    conf = write(tmp_path, "nginx.conf", "http { server { location / {\n"
                 '  proxy_set_header Authorization "Basic cGFydG5lcjpXaW50ZXIyMDI0IQ==";\n'
                 "  proxy_set_header Host $host;\n} } }\n")
    values = [s.value for s in parse([conf]).settings if s.key == "proxy_set_header"]
    assert values == [MASK, "Host $host"]


def test_negative_number_is_not_a_relative_list():
    # found by the rule-draft probes: '-1' became '0' (relative to default '0') and passed
    from sca.audit.engine import evaluate_check
    from sca.audit.models import Check, ConfigDoc, Op, Setting, Status

    doc = ConfigDoc(kind="sysctl", files=["f"],
                    settings=[Setting(key="fs.suid_dumpable", value="-1", file="f", line=1)])
    check = Check(key="fs.suid_dumpable", op=Op.EQ, value="0", default="0")
    assert evaluate_check(check, doc).status == Status.FAIL
