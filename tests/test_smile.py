from knitweb.fabric.snapshot import web_snapshot
from knitweb.fabric.web import Web
from knitweb.lens.smile import SMILELens


def test_valine():
    w = Web()
    s = w.weave(dict(kind="casmi-spectrum"))
    p = w.weave(dict(kind="casmi-spectral-signal", mass_e8=7208100000))
    w.link(s, p, "strongSignal")
    for name in ("valine", "alternative amine"):
        w.link(p, w.weave(dict(kind="ms-fragment-ion", name=name)), "massCompatible")
    lens = SMILELens()
    snap = web_snapshot(w)
    assert lens("trace_fragment", snap, dict(node=s))["ambiguous"]
    assert lens("explain_relation", snap, dict(node=p, target=s))["path"] == [
        dict(src=s, dst=p, rel="strongSignal")
    ]
    assert snap == web_snapshot(w)
    a, b = [w.weave(dict(kind="smile-candidate", smiles=x)) for x in ("C", "CC")]
    trusted = []
    for stance in ("supports", "opposes"):
        trusted.append(
            w.weave(
                dict(
                    kind="smile-claim", spectrum=s, candidate=a, source=p, stance=stance
                )
            )
        )
    snap = web_snapshot(w)
    assert not lens("find_contradictions", snap, dict(node=a))["evidence"]
    lens = SMILELens(trusted)
    assert (
        lens("explain_relation", snap, dict(node=a, target=b))["status"]
        == "disconnected"
    )
    x, y = lens(
        "compare_candidates", snap, dict(spectrum=s, candidate_a=a, candidate_b=b)
    )["comparison"]
    assert x["conflict"] and y["uncertainty"] == "unknown"
    assert lens("find_contradictions", snap, dict(node=a))["evidence"] == [x]
    snap["records"][trusted[0]]["stance"] = "opposes"
    assert not lens("find_contradictions", snap, dict(node=a))["evidence"]
    assert lens("bad", snap, {})["status"] == "unsupported"
    assert (
        SMILELens(max_nodes=1)("trace_fragment", snap, dict(node=s))["status"]
        == "graph-limit"
    )
    bad = w.weave(dict(kind="smile-claim", candidate=[]))
    assert SMILELens([bad])("trace_fragment", web_snapshot(w), dict(node=s))[
        "ambiguous"
    ]
