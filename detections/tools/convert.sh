#!/usr/bin/env bash
# Converts every Sigma rule into Splunk SPL and Elastic (Lucene, ECS) queries.
# Usage: tools/convert.sh   (run from the detections/ folder; needs sigma-cli)
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p queries/splunk queries/elastic
for rule in sigma/*.yml; do
  name=$(basename "$rule" .yml)
  sigma convert -t splunk -p splunk_windows "$rule" 2>/dev/null | grep -v '^Parsing' > "queries/splunk/$name.spl"
  sigma convert -t lucene -p ecs_windows "$rule" 2>/dev/null | grep -v '^Parsing' > "queries/elastic/$name.lucene"
done
echo "converted $(ls sigma/*.yml | wc -l) rules"
