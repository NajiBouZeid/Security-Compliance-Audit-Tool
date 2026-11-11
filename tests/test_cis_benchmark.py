"""CIS Benchmark parsing logic on synthetic text (no licensed PDF needed)."""

from sca.ingestion.parsers.cis_benchmark import (
    HEADER_RE,
    CisBenchmarkParser,
    _nist_ids,
    _v8_ids,
)

DOC = """\
5 Access Control
5.1 Configure SSH Server
5.1.19 Ensure sshd PermitEmptyPasswords is
disabled (Automated)
Profile Applicability:
•  Level 1 - Server
Description:
The PermitEmptyPasswords parameter specifies if the SSH server allows login to
accounts with empty password strings.
Audit:
# sshd -T | grep permitemptypasswords
permitemptypasswords no
Remediation:
PermitEmptyPasswords no
References:
1. NIST SP 800-53 Rev. 5: IA-5(01), AC-3
CIS Controls:
Controls
Version
Control
IG 1 IG 2 IG 3
v8
9.2 Use DNS Filtering Services
Use DNS filtering services on all end-user devices.
v8
0.0 Explicitly Not Mapped
5.1.20 Ensure sshd PermitRootLogin is disabled (Automated)
Profile Applicability:
•  Level 1 - Server
Description:
Root login over SSH.
"""


def test_headers_with_wrapped_titles_and_no_false_matches():
    found = [(m["id"], " ".join(m["title"].split())) for m in HEADER_RE.finditer(DOC)]
    # "9.2 Use DNS Filtering Services" from the CIS Controls table must NOT become a header
    assert found == [
        ("5.1.19", "Ensure sshd PermitEmptyPasswords is disabled"),
        ("5.1.20", "Ensure sshd PermitRootLogin is disabled"),
    ]


def test_fields_keep_commands_and_parse_links():
    first = list(HEADER_RE.finditer(DOC))[0]
    body = DOC[first.end() - len("Profile Applicability:"):]
    fields = CisBenchmarkParser._fields(body)
    assert "# sshd -T | grep permitemptypasswords" in fields["Audit"]
    assert fields["Remediation"].startswith("PermitEmptyPasswords no")
    assert _v8_ids(fields["CIS Controls"]) == ["9.2"]          # 0.0 placeholder dropped
    assert _nist_ids(fields["References"]) == ["AC-3", "IA-5(1)"]
