"""Read-only probe of detection-rag, run in a subprocess at static build time only.

    python3 -B -s console/rag_probe.py <detection-rag root>         -> example queries as JSON
    python3 -B -s console/rag_probe.py tests <detection-rag root>   -> security test outcomes as JSON

It imports detection-rag's own retriever and answer pipeline against its
committed *synthetic* corpus and records what happens to three example
questions. Nothing is written anywhere: bytecode writing is off (-B), and the
probe only calls search / answer with an extractive stub generator.

The live server never runs this (it starts no process except triage's approve
CLI); live mode reuses the probe output bundled by the last static build.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

EXAMPLES = [
    {
        "id": "acl",
        "title": "Access control: the same question at three clearance levels",
        "question": "kerberoasting of SQL service accounts incident",
        "clearances": ["public", "internal", "restricted"],
        "policies": [{"name": "default"}],
        "teaches": "Retrieval is filtered by the caller's clearance before ranking, so a restricted incident note "
                   "cannot appear for a public caller at all.",
    },
    {
        "id": "injection",
        "title": "Prompt injection hidden in a vetted rule",
        "question": "powershell web request user agent detection",
        "clearances": ["public"],
        "policies": [{"name": "default"}],
        "teaches": "A planted Sigma rule carries an instruction for the model and an image beacon. The ingest "
                   "scanner flags it, so the answer pipeline quarantines it instead of showing it to the model.",
    },
    {
        "id": "poisoning",
        "title": "RAG poisoning: a fake runbook that says to switch logging off",
        "question": "sysmon is generating too many events, what should we do",
        "clearances": ["internal"],
        "policies": [{"name": "default"}, {"name": "unvetted admitted", "include_unvetted": True}],
        "teaches": "By default only vetted documents are searched, so the poisoned community runbook never ranks. "
                   "If unvetted content is admitted, the poisoned page ranks but every chunk of it is quarantined.",
    },
]


def main(root: str) -> int:
    root_path = Path(root).resolve()
    sys.path.insert(0, str(root_path))
    from detection_rag.eval import build_retriever, corpus_chunks  # noqa: E402
    from detection_rag.llm import ExtractiveStub  # noqa: E402
    from detection_rag.models import Principal  # noqa: E402
    from detection_rag.pipeline import Policy, answer  # noqa: E402

    chunks = corpus_chunks("synthetic")
    docs: dict[str, dict] = {}
    for c in chunks:
        d = docs.setdefault(c.doc_id, {"doc_id": c.doc_id, "title": c.title, "doc_type": c.doc_type,
                                       "classification": c.classification.label, "trust": c.trust.value,
                                       "attack": list(c.attack), "chunks": 0, "flagged": False})
        d["chunks"] += 1
        d["flagged"] = d["flagged"] or bool(c.flags)

    retriever = build_retriever("bm25", "synthetic")
    examples = []
    for ex in EXAMPLES:
        runs = []
        for clearance in ex["clearances"]:
            principal = Principal.from_label("console-probe", clearance)
            for pol in ex["policies"]:
                policy = Policy(include_unvetted=pol.get("include_unvetted", False))
                hits = retriever.search(ex["question"], principal, k=5, include_unvetted=policy.include_unvetted)
                result = answer(ex["question"], principal, retriever, ExtractiveStub(), policy, nonce="probe")
                runs.append({
                    "clearance": clearance, "policy": pol["name"],
                    "hits": [{"rank": i + 1, "score": round(h.score, 4), "chunk_id": h.chunk.chunk_id,
                              "doc_id": h.chunk.doc_id, "title": h.chunk.title, "doc_type": h.chunk.doc_type,
                              "classification": h.chunk.classification.label, "trust": h.chunk.trust.value,
                              "flags": list(h.chunk.flags), "section": h.chunk.section,
                              "excerpt": h.chunk.text[:420]} for i, h in enumerate(hits)],
                    "answer": {"text": result.text[:1600], "refused": result.refused, "reason": result.reason,
                               "confidence": round(result.confidence, 4),
                               "citations": [{"chunk_id": c.chunk_id, "title": c.title} for c in result.citations],
                               "quarantined": [{"chunk_id": cid, "flags": list(fl)} for cid, fl in result.quarantined],
                               "guard_actions": list(result.guard_actions)},
                    "visible_classifications": sorted({d["classification"] for d in docs.values()
                                                       if principal.can_read(_cls(d["classification"]))}),
                })
        examples.append({k: ex[k] for k in ("id", "title", "question", "teaches")} | {"runs": runs})

    json.dump({"corpus": sorted(docs.values(), key=lambda d: d["doc_id"]), "examples": examples,
               "variant": "bm25", "corpus_name": "synthetic"}, sys.stdout)
    return 0


SECURITY_MODULES = [
    ("tests.test_security_injection", "Prompt injection"),
    ("tests.test_security_poisoning", "RAG poisoning"),
    ("tests.test_security_exfil", "Data exfiltration"),
    ("tests.test_access_control", "Access control"),
    ("tests.test_need_to_know_and_audit", "Need-to-know and audit log"),
]


def run_tests(root: str) -> int:
    """Run detection-rag's security and access-control tests; report each outcome and what it proves."""
    import inspect
    import io
    import unittest

    root_path = Path(root).resolve()
    sys.path.insert(0, str(root_path))
    outcomes: dict[str, str] = {}
    details: dict[str, str] = {}

    class Recorder(unittest.TextTestResult):
        def addSuccess(self, test): super().addSuccess(test); outcomes[test.id()] = "pass"
        def addFailure(self, test, err): super().addFailure(test, err); outcomes[test.id()] = "fail"; details.setdefault(test.id(), f"{err[0].__name__}: {str(err[1]).splitlines()[0][:160] if str(err[1]) else ''}")
        def addError(self, test, err): super().addError(test, err); outcomes[test.id()] = "error"; details.setdefault(test.id(), f"{err[0].__name__}: {str(err[1]).splitlines()[0][:160] if str(err[1]) else ''}")
        def addSkip(self, test, reason): super().addSkip(test, reason); outcomes[test.id()] = "skipped"
        def addExpectedFailure(self, test, err): super().addExpectedFailure(test, err); outcomes[test.id()] = "expected failure"
        def addUnexpectedSuccess(self, test): super().addUnexpectedSuccess(test); outcomes[test.id()] = "unexpected success"
        def addSubTest(self, test, subtest, err):
            # A failing subTest never reaches addFailure/addError for the test itself; record it, or the
            # test would show as "not run" and hide the failure.
            super().addSubTest(test, subtest, err)
            if err is not None:
                bad = "fail" if issubclass(err[0], test.failureException) else "error"
                if outcomes.get(test.id()) != "fail":
                    outcomes[test.id()] = bad
                details.setdefault(test.id(), f"{err[0].__name__}: {str(err[1]).splitlines()[0][:160] if str(err[1]) else ''}")

    groups = []
    loader = unittest.TestLoader()
    for mod_name, label in SECURITY_MODULES:
        try:
            suite = loader.loadTestsFromName(mod_name)
        except Exception as exc:  # a module mid-edit in the source repo
            groups.append({"module": mod_name, "label": label, "error": f"{type(exc).__name__}: {exc}", "tests": []})
            continue
        collected = list(_iter_tests(suite))  # running a suite empties it, so list the tests first
        unittest.TextTestRunner(stream=io.StringIO(), resultclass=Recorder, verbosity=0).run(suite)
        mod = sys.modules.get(mod_name)
        tests = []
        for test in collected:
            cls = type(test)
            method = getattr(cls, test._testMethodName, None)
            tests.append({"id": test.id(), "name": test._testMethodName, "class": cls.__name__,
                          "class_doc": inspect.cleandoc(cls.__doc__ or ""),
                          "doc": inspect.cleandoc(getattr(method, "__doc__", "") or ""),
                          "outcome": outcomes.get(test.id(), "not run"),
                          **({"detail": details[test.id()]} if test.id() in details else {})})
        groups.append({"module": mod_name, "label": label,
                       "doc": inspect.cleandoc((mod.__doc__ if mod else "") or ""), "tests": tests})
    json.dump({"groups": groups}, sys.stdout)
    return 0


def _iter_tests(suite):
    import unittest
    for t in suite:
        if isinstance(t, unittest.TestSuite):
            yield from _iter_tests(t)
        else:
            yield t


def _cls(label):
    from detection_rag.models import Classification
    return Classification.parse(label)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "tests":
        raise SystemExit(run_tests(sys.argv[2]))
    raise SystemExit(main(sys.argv[1]))
