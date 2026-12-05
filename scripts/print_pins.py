"""Print Vuln Agent's two rounds and Review Agent's check between them. Does not install npm."""

import json
from pathlib import Path

from bluedesk.review import Review
from bluedesk.logic import plan_commits
from bluedesk.vuln import Vuln

package = json.loads((Path(__file__).resolve().parents[1] / "fixtures" / "package.json").read_text())
vuln = Vuln()
first = vuln.classify(package)
print(f"Vuln Agent round 1: {first[0].package} {first[0].from_version} -> {first[0].to_version} {', '.join(first[0].advisory_ids)}")
commits = plan_commits(package)
print(Review().report(commits[0][1]))
second = vuln.classify(commits[0][1])
print(f"Vuln Agent round 2: {second[0].package} {second[0].from_version} -> {second[0].to_version} {', '.join(second[0].advisory_ids)}")
