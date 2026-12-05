"""Print Zerodon's two rounds and Gate's check between them. Does not install npm."""

import json
from pathlib import Path

from bluedesk.gate import Gate
from bluedesk.logic import plan_commits
from bluedesk.zerodon import Zerodon

package = json.loads((Path(__file__).resolve().parents[1] / "fixtures" / "package.json").read_text())
zerodon = Zerodon()
first = zerodon.classify(package)
print(f"Zerodon round 1: {first[0].package} {first[0].from_version} -> {first[0].to_version} {', '.join(first[0].advisory_ids)}")
commits = plan_commits(package)
print(Gate().report(commits[0][1]))
second = zerodon.classify(commits[0][1])
print(f"Zerodon round 2: {second[0].package} {second[0].from_version} -> {second[0].to_version} {', '.join(second[0].advisory_ids)}")
