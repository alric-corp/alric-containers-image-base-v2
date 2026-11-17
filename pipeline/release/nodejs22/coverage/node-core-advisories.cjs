'use strict';
// Evaluate the running Node.js against a saved copy of the official core advisory index
// of the Node.js project (nodejs/security-wg, vuln/core/index.json).
//
// usage: node node-core-advisories.cjs INDEX_JSON [VERSION]
//
// The rule is the one of the project's own tool, is-my-node-vulnerable: an entry applies
// when the version satisfies "vulnerable", does not satisfy "patched", and the platform is
// in "affectedEnvironments". Ranges are evaluated by the semver package that ships inside
// npm, the reference implementation; nothing is installed and no network is used.
// It runs in the -dev member, where npm exists. An experiment: it is not a gate.
const fs = require('node:fs');
const semver = require(process.env.SEMVER_PATH || '/usr/lib/node_modules/npm/node_modules/semver');

const index = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const version = process.argv[3] || process.version;
const applicable = [];
for (const [id, entry] of Object.entries(index)) {
  const environments = entry.affectedEnvironments || ['all'];
  if (!environments.includes('all') && !environments.includes(process.platform)) continue;
  if (semver.satisfies(version, entry.vulnerable) && !semver.satisfies(version, entry.patched)) {
    applicable.push({ id, cve: entry.cve, severity: entry.severity || null, patched: entry.patched,
      description: entry.description || null });
  }
}
process.stdout.write(`${JSON.stringify({ version, platform: process.platform, semver: semver.SEMVER_SPEC_VERSION,
  index_entries: Object.keys(index).length, applicable_entries: applicable.length,
  cves: [...new Set(applicable.flatMap((entry) => entry.cve || []))].sort(), applicable }, null, 1)}\n`);
