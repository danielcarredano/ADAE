"""Write scorecards from the actual run results."""
import json
import sys
from pathlib import Path

r = json.loads(Path(sys.argv[1]).read_text())
out = Path(sys.argv[2])
(out/'scorecard.json').write_text(json.dumps(r, indent=2)+'\n')
rows = [f"# ADAE proof pack: {r['commit'][:12]}", '', f"Python {r['python']}; setup {r['setup_seconds']}s; checks {r['measurement_seconds']:.1f}s.", '']
for name, check in r['checks'].items():
    rows.append(f"- {name}: **{check['status']}** {json.dumps(check.get('result',check.get('error')))}")
rows += ['', 'Latency is for 100 serial in-process witness verifications of a synthetic bundle.', '', 'Not measured: ' + '; '.join(r['untested']) + '.']
(out/'scorecard.md').write_text('\n'.join(rows)+'\n')
