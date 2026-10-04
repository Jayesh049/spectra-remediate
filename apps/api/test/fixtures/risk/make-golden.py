"""Write golden.json: seeded risk inputs and what the starter-kit engine (risk.py) answers for each.

The TypeScript engine is a port of risk.py, and T-P2-RSK-PAR checks the port against this file case by
case. Run it once, with the starter kit's risk.py, whenever the original engine changes:

    python make-golden.py <path to starter-kit/risk.py>

The seed is fixed, so the file only changes when the engine does. Exact rounding ties (x.25, x.75,
0.125 and the like) are mixed in on purpose, because that is where Python and JavaScript differ.
"""
import importlib.util
import json
import random
import sys
from pathlib import Path

CASES = 1000

spec = importlib.util.spec_from_file_location("risk", sys.argv[1])
risk = importlib.util.module_from_spec(spec)
sys.modules["risk"] = risk
spec.loader.exec_module(risk)

rng = random.Random(20261001)
TIES = [0.0, 0.125, 0.25, 0.375, 0.5, 0.625, 0.75, 0.875, 0.9, 1.0]


def maybe(value):
    return None if rng.random() < 0.3 else value


cases = []
for n in range(CASES):
    cvss = maybe(rng.choice([rng.uniform(0, 10), rng.choice([0.0, 2.5, 7.5, 9.8, 10.0])]))
    epss = maybe(rng.choice([rng.uniform(0, 1), rng.choice(TIES)]))
    inputs = risk.RiskInputs(
        severity=rng.choice(["critical", "high", "medium", "low", "info"]),
        cvss=cvss,
        confidence=rng.choice(["high", "medium", "low"]),
        reach=rng.choice(["reachable", "unknown", "not_reachable", "n/a"]),
        epss_percentile=epss,
        kev=rng.random() < 0.2,
        actively_probed=rng.random() < 0.1,
        readily_exploitable=rng.random() < 0.3,
        exposure=rng.choice(["internet", "internal", "not_deployed", "unknown"]),
        criticality=rng.choice([1, 2, 3]),
    )
    result = risk.assess(inputs)
    cases.append(
        [
            inputs.severity,
            inputs.cvss,
            inputs.confidence,
            inputs.reach,
            inputs.epss_percentile,
            inputs.kev,
            inputs.actively_probed,
            inputs.readily_exploitable,
            inputs.exposure,
            inputs.criticality,
            int(result.bucket),
            result.score,
            list(result.reasons),
        ]
    )

out = Path(__file__).with_name("golden.json")
out.write_text(
    json.dumps(
        {
            "fields": [
                "severity", "cvss", "confidence", "reach", "epss_percentile", "kev", "actively_probed",
                "readily_exploitable", "exposure", "criticality", "bucket", "score", "reasons",
            ],
            "cases": cases,
        },
        separators=(",", ":"),
    ),
    encoding="utf-8",
)
print(f"wrote {out} with {len(cases)} cases")
