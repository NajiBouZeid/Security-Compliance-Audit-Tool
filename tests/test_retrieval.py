"""Chunking, BM25, id extraction and citation checking (no model / Qdrant needed)."""

from sca.core.schemas import Control, ControlKind, Framework, SourceRef
from sca.qa.answer import NOT_FOUND, check_citations
from sca.retrieval import sparse
from sca.retrieval.chunking import MAX_CHARS, chunk_control, split_text
from sca.retrieval.search import Hit, query_ids

SRC = SourceRef(file="x", sha256="0" * 64)


def ctl(**kw) -> Control:
    base = dict(framework=Framework.NIST_800_53, version="rev5", control_id="AC-7",
                kind=ControlKind.CONTROL, title="Unsuccessful Logon Attempts", source=SRC)
    return Control(**{**base, **kw})


def test_split_text_respects_limit_and_keeps_everything():
    text = "\n\n".join(f"Paragraph {i} " + "word " * 120 for i in range(10))
    parts = split_text(text)
    assert len(parts) > 1
    assert all(len(p) <= MAX_CHARS for p in parts)
    assert " ".join(parts).split() == text.split()


def test_chunk_fields_header_and_skips():
    c = chunk_control(ctl(text="Enforce a limit of consecutive invalid logon attempts.",
                          guidance="Discussion text."))
    assert [x.field for x in c] == ["main", "guidance"]
    assert c[0].embed_text.startswith("NIST SP 800-53 rev5 - AC-7 Unsuccessful Logon Attempts")
    assert c[0].point_id == chunk_control(ctl(text="other"))[0].point_id   # stable ids

    assert chunk_control(ctl(text="x", extra={"withdrawn": True})) == []
    assert chunk_control(ctl(control_id="AC", kind=ControlKind.FAMILY, title="Access")) == []
    iso = chunk_control(ctl(framework=Framework.ISO_27001, version="2022",
                            control_id="A.8.5", title="Secure authentication"))
    assert len(iso) == 1 and iso[0].body == "Secure authentication"


def test_benchmark_remediation_chunk():
    c = chunk_control(ctl(framework=Framework.CIS_BENCHMARK, version="debian-12-v2.0.0",
                          control_id="5.1.20", kind=ControlKind.RECOMMENDATION,
                          title="Ensure sshd PermitRootLogin is disabled", text="Root login.",
                          extra={"audit": "sshd -T | grep permitrootlogin",
                                 "remediation": "PermitRootLogin no"}))
    rem = [x for x in c if x.field == "remediation"][0]
    assert "Audit:\nsshd -T" in rem.body and "PermitRootLogin no" in rem.body


def test_tokenizer_keeps_identifiers_whole():
    toks = sparse.tokenize("AC-2(1), T1059.001, PR.AA-01, A.5.15, V6.2.1, 5.1.19 and SHA-256")
    for t in ("ac-2(1)", "t1059.001", "pr.aa-01", "a.5.15", "v6.2.1", "5.1.19"):
        assert t in toks
    assert "and" not in toks and "sha-25" not in toks
    assert sparse.tokenize("Sécurité") == ["securite"]


def test_bm25_saturation_and_length_norm():
    i1, v1 = sparse.doc_vector("lockout", avg_len=10)
    _, v3 = sparse.doc_vector("lockout lockout lockout", avg_len=10)
    assert len(i1) == 1 and v1[0] < v3[0] < 3 * v1[0]          # tf saturates
    def weight(text: str) -> float:
        idx, val = sparse.doc_vector(text, avg_len=10)
        return dict(zip(idx, val, strict=True))[sparse.term_index("lockout")]

    assert weight("lockout policy") > weight("lockout " + "filler " * 40)   # long docs penalised


def test_query_ids():
    assert query_ids("What does ac-02(01) say vs AC-7 and T1110.001?") == [
        "AC-2(1)", "AC-7", "T1110.001"]
    assert query_ids("ISO A.8.5 and CIS 5.1.20, ANSSI R12") == ["A.8.5", "5.1.20", "R12"]


def _hits(n: int) -> list[Hit]:
    return [Hit(chunk=chunk_control(ctl(control_id=f"AC-{i}", text=f"text {i}"))[0])
            for i in range(1, n + 1)]


def test_check_citations_maps_and_strips_invalid():
    ans = check_citations("q", "Lock after 3 attempts [S1]. Also logging [S2][S9].", _hits(2))
    assert [c.uid for c in ans.citations] == ["nist-800-53:rev5:AC-1", "nist-800-53:rev5:AC-2"]
    assert ans.invalid_tags == ["S9"] and "[S9]" not in ans.text
    assert ans.grounded

    assert not check_citations("q", "Lock after 3 attempts.", _hits(2)).grounded
    nf = check_citations("q", NOT_FOUND, _hits(2))
    assert nf.grounded and nf.not_found


def test_literal_check_catches_wrong_file_and_invented_command():
    from sca.qa.verify import verify_literals

    src = ("Create or edit a *.conf file in the /etc/ssh/sshd_config.d/ and set the\n"
           "PermitRootLogin parameter to no:\nPermitRootLogin no\n# sshd -T | grep permitrootlogin")
    hit = Hit(chunk=chunk_control(ctl(text=src))[0])
    text = ("Edit `/etc/ssh/sshd_config` and set:\n```\nPermitRootLogin no\n```\n"
            "Then run `systemctl restart ssh` and `# sshd -T | grep permitrootlogin` [S1].")
    found = {c.literal: c.found for c in verify_literals(check_citations("q", text, [hit]))}
    assert found == {"/etc/ssh/sshd_config": False,            # prefix of sshd_config.d/
                     "PermitRootLogin no": True,
                     "systemctl restart ssh": False,            # invented step
                     "sshd -T | grep permitrootlogin": True}


def test_nli_claims_inherit_paragraph_citation_and_skip_code():
    from sca.qa.verify import claims

    text = ("Set PermitRootLogin to no in a drop-in file.\nIt must be above any Include entry. "
            "This prevents direct root access [S1].\n\n```\nPermitRootLogin no\n```\n\n"
            "Restart the daemon afterwards to apply it.")
    got = claims(text)
    assert [c.tags for c in got] == [["S1"], ["S1"], ["S1"], []]   # inherited backwards
    assert all(c.text != "PermitRootLogin no" for c in got)        # code: literal check
    assert got[-1].text.startswith("Restart")                      # reported as uncited


def test_list_items_are_checked_with_their_lead_in():
    from sca.qa.verify import claims

    text = ("L'ANSSI recommande plusieurs mesures : [S1]\n"
            "1. Sensibiliser les utilisateurs aux risques des mots de passe.\n"
            "2. Protéger les mots de passe stockés sur les systèmes [S3].\n"
            "Ceci est une phrase normale sans liste ni citation ici.")
    got = claims(text)
    assert got[0].hypothesis == ("L'ANSSI recommande plusieurs mesures : "
                                 "sensibiliser les utilisateurs aux risques des mots de passe.")
    assert got[0].tags == ["S1"] and got[1].tags == ["S3"]          # own tag wins
    assert got[2].hypothesis == got[2].text and got[2].tags == []  # lead ends with the list


def test_citation_after_full_stop_belongs_to_the_sentence():
    # found by eval_qa.py: "... roles. [S2]" lost its tag, so the whole list was "uncited"
    from sca.qa.verify import claims

    text = ("The plan must include the following:\n\n"
            "1. Provide a roadmap for the incident response capability;\n"
            "2. Explicitly designate responsibility for incident response to roles. [S2]\n\n"
            "Coordinate it with business continuity plans and disaster recovery. [S4]")
    got = {c.text: c.tags for c in claims(text)}
    assert got["Provide a roadmap for the incident response capability;"] == ["S2"]
    assert got["Coordinate it with business continuity plans and disaster recovery."] == ["S4"]


def test_answer_that_also_says_not_found_is_not_grounded():
    from sca.qa.answer import NOT_FOUND, check_citations

    a = check_citations("q", f"Edit the file and restart the service.\n\n{NOT_FOUND} [S1]",
                        _hits(2))
    assert not a.grounded
    assert check_citations("q", f"{NOT_FOUND} [S1]", _hits(2)).grounded
