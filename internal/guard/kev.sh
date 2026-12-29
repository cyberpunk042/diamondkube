#!/bin/sh
# Makes kev.json.gz: the public list of vulnerabilities that are being exploited, made small enough
# to ship inside the program. Run it before a release. The program also fetches newer lists itself.
set -eu
cd "$(dirname "$0")"
curl -fsSL https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json |
  jq -c '{dateReleased, vulnerabilities: [.vulnerabilities[] | {cveID, dateAdded, vulnerabilityName, knownRansomwareCampaignUse}]}' |
  gzip -9n >kev.json.gz.new
mv kev.json.gz.new kev.json.gz
