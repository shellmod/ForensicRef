#!/usr/bin/env node
const fs = require("fs");
const path = require("path");

const dataFile = path.join(__dirname, "..", "js", "data.js");
const outFile  = path.join(__dirname, "..", "api", "artifacts.json");

const src = fs.readFileSync(dataFile, "utf8");

const fn = new Function(src + "\nreturn { ARTIFACTS, CATEGORIES, PLAYBOOKS, CORRELATIONS, GUIDES };");
const { ARTIFACTS, CATEGORIES, PLAYBOOKS, CORRELATIONS, GUIDES } = fn();

const output = {
  info: {
    name: "ForensicRef",
    version: "4.0",
    description: "Windows, Linux & macOS forensic artifacts reference with playbooks, guides, correlations",
    artifact_count: ARTIFACTS.length,
    playbook_count: PLAYBOOKS.length,
    guide_count: GUIDES.length,
    correlation_count: CORRELATIONS.length,
    categories: CATEGORIES.map(c => c.id),
    generated: new Date().toISOString()
  },
  categories: CATEGORIES,
  artifacts: ARTIFACTS,
  playbooks: PLAYBOOKS,
  correlations: CORRELATIONS,
  guides: GUIDES
};

fs.writeFileSync(outFile, JSON.stringify(output, null, 2));
console.log(`Exported ${ARTIFACTS.length} artifacts to ${outFile}`);
