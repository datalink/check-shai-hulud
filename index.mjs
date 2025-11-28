#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import {
  satisfies,
  intersects,
  valid,
  validRange
} from "semver";

/**
 * Simple CLI args:
 *   node check-shai-hulud.mjs [projectRoot] [csvPath]
 */
const projectRoot = path.resolve(process.argv[2] || process.cwd());
const csvPath =
  process.argv[3] ||
  path.join(projectRoot, "shai-hulud-2-packages.csv");

function readJson(filePath) {
  return JSON.parse(fs.readFileSync(filePath, "utf8"));
}

function parseCompromisedCsv(csvText) {
  const lines = csvText.split(/\r?\n/);
  const index = new Map(); // name -> { raw, ranges[] }

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line) continue;

    // skip header
    if (/^"?package"?\s*,/i.test(line)) continue;

    const comma = line.indexOf(",");
    if (comma === -1) continue;

    let pkg = line.slice(0, comma).trim();
    let spec = line.slice(comma + 1).trim();

    // strip optional quotes
    pkg = pkg.replace(/^"+|"+$/g, "");
    spec = spec.replace(/^"+|"+$/g, "");

    if (!pkg) continue;

    const ranges = spec
      .split("||")
      .map((part) => part.trim())
      .filter(Boolean)
      .map((part) => {
        // drop leading "=" or "==" and extra whitespace
        return part.replace(/^=+\s*/, "");
      });

    index.set(pkg, {
      raw: spec,
      ranges: ranges.length ? ranges : []
    });
  }

  return index;
}

function addInstalled(map, name, version) {
  if (!name || !version) return;
  if (!map.has(name)) {
    map.set(name, new Set());
  }
  map.get(name).add(version);
}

function collectInstalledFromV1Deps(deps, map) {
  if (!deps) return;
  for (const [name, info] of Object.entries(deps)) {
    if (info && typeof info === "object") {
      if (info.version) {
        addInstalled(map, name, info.version);
      }
      if (info.dependencies) {
        collectInstalledFromV1Deps(info.dependencies, map);
      }
    }
  }
}

function collectInstalledFromLock(lock) {
  const installed = new Map();

  if (lock.packages && typeof lock.packages === "object") {
    // npm 7+
    for (const [pkgPath, info] of Object.entries(lock.packages)) {
      if (!info || typeof info !== "object") continue;
      const version = info.version;
      if (!version) continue;

      let name = info.name;
      if (!name) {
        // derive from the path "node_modules/.../name"
        if (pkgPath === "") continue; // root
        const parts = pkgPath.split("node_modules/").filter(Boolean);
        if (!parts.length) continue;
        name = parts[parts.length - 1];
      }

      addInstalled(installed, name, version);
    }
  } else if (lock.dependencies && typeof lock.dependencies === "object") {
    // npm 6 / lockfile v1
    collectInstalledFromV1Deps(lock.dependencies, installed);
  }

  return installed;
}

function collectDeclaredRanges(pkgJson) {
  const sections = [
    "dependencies",
    "devDependencies",
    "peerDependencies",
    "optionalDependencies",
    "bundledDependencies",
    "bundleDependencies"
  ];

  const declared = new Map();

  for (const section of sections) {
    const deps = pkgJson[section];
    if (!deps || typeof deps !== "object") continue;
    for (const [name, rangeSpec] of Object.entries(deps)) {
      if (typeof rangeSpec === "string") {
        declared.set(name, rangeSpec.trim());
      }
    }
  }

  return declared;
}

function findLockfileMatches(installed, compromised) {
  const matches = [];

  for (const [name, versions] of installed.entries()) {
    const comp = compromised.get(name);
    if (!comp) continue;

    for (const version of versions) {
      const vValid = valid(version);
      let matched = false;

      if (comp.ranges.length === 0) {
        // no usable ranges: fall back to raw string exact match
        if (comp.raw && comp.raw.replace(/^=+\s*/, "") === version) {
          matched = true;
        }
      } else {
        for (const range of comp.ranges) {
          const rValid = validRange(range);
          if (vValid && rValid) {
            if (satisfies(version, range)) {
              matched = true;
              break;
            }
          } else {
            // fallback: exact string compare
            if (version === range) {
              matched = true;
              break;
            }
          }
        }
      }

      if (matched) {
        matches.push({
          name,
          version,
          rawSpec: comp.raw
        });
      }
    }
  }

  return matches;
}

function findRangeRisks(declared, compromised, installedMatchesNames) {
  const risks = [];

  for (const [name, declaredRange] of declared.entries()) {
    const comp = compromised.get(name);
    if (!comp) continue;

    // If we already have a confirmed installed match, this
    // is already reported as a real hit.
    if (installedMatchesNames.has(name)) continue;

    const dValid = validRange(declaredRange);
    if (!dValid) continue;

    let intersectsAny = false;

    for (const range of comp.ranges) {
      const cValid = validRange(range);
      if (!cValid) continue;
      if (intersects(dValid, cValid)) {
        intersectsAny = true;
        break;
      }
    }

    if (intersectsAny) {
      risks.push({
        name,
        declaredRange,
        rawSpec: comp.raw
      });
    }
  }

  return risks;
}

async function main() {
  if (!fs.existsSync(csvPath)) {
    console.error(`CSV not found: ${csvPath}`);
    console.error(
      "Download from Wiz and provide the path, e.g.:\n" +
        "  node check-shai-hulud.mjs . ./shai-hulud-2-packages.csv"
    );
    process.exit(1);
  }

  const pkgJsonPath = path.join(projectRoot, "package.json");
  const lockPath = path.join(projectRoot, "package-lock.json");

  if (!fs.existsSync(pkgJsonPath) || !fs.existsSync(lockPath)) {
    console.error("package.json or package-lock.json not found in:");
    console.error(`  ${projectRoot}`);
    process.exit(1);
  }

  const pkgJson = readJson(pkgJsonPath);
  const lockJson = readJson(lockPath);
  const csvText = fs.readFileSync(csvPath, "utf8");

  const compromised = parseCompromisedCsv(csvText);
  const installed = collectInstalledFromLock(lockJson);
  const declared = collectDeclaredRanges(pkgJson);

  const lockMatches = findLockfileMatches(installed, compromised);
  const installedMatchNames = new Set(lockMatches.map((m) => m.name));
  const rangeRisks = findRangeRisks(
    declared,
    compromised,
    installedMatchNames
  );

  console.log(`Project: ${projectRoot}`);
  console.log(`Compromised CSV: ${csvPath}`);
  console.log("");

  if (lockMatches.length) {
    console.log("=== CONFIRMED MATCHES (package-lock.json) ===");
    for (const m of lockMatches) {
      console.log(
        `- ${m.name}@${m.version}  (malicious spec: "${m.rawSpec}")`
      );
    }
    console.log("");
  } else {
    console.log(
      "No confirmed matches in package-lock.json against the Wiz CSV."
    );
    console.log("");
  }

  if (rangeRisks.length) {
    console.log(
      "=== POTENTIAL RISK (package.json ranges intersect malicious versions) ==="
    );
    for (const r of rangeRisks) {
      console.log(
        `- ${r.name}: declared "${r.declaredRange}", Wiz spec "${r.rawSpec}"`
      );
    }
    console.log(
      "\nThese are not confirmed installs, but your version range could pull a malicious version."
    );
  } else {
    console.log(
      "No overlapping ranges found in package.json for known compromised packages."
    );
  }
}

main().catch((err) => {
  console.error("Error while checking for Shai-Hulud 2.0 packages:");
  console.error(err);
  process.exit(1);
});
