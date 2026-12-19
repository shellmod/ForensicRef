#!/usr/bin/env node
const fs = require("fs");
const path = require("path");

const dataFile = path.join(__dirname, "..", "js", "data.js");
const outFile  = path.join(__dirname, "..", "api", "artifacts.json");

const src = fs.readFileSync(dataFile, "utf8");

const fn = new Function(src + "\nreturn { ARTIFACTS, CATEGORIES };");
const { ARTIFACTS, CATEGORIES } = fn();

const output = {
  info: {
    name: "ForensicRef",
    version: "2.0",
    description: "Windows, Linux & macOS forensic artifacts reference",
    artifact_count: ARTIFACTS.length,
    categories: CATEGORIES.map(c => c.id),
    generated: new Date().toISOString()
  },
  categories: CATEGORIES,
  artifacts: ARTIFACTS
};

fs.writeFileSync(outFile, JSON.stringify(output, null, 2));
console.log(`Exported ${ARTIFACTS.length} artifacts to ${outFile}`);
