/**
 * check-engine.js — Client-side Dockerfile security analyzer
 *
 * A 1:1 JavaScript port of consec's 10 Python security rules (CSC-001 → CSC-010).
 * Same rule IDs, same detection logic, same output format.
 *
 * Source: consec/rules.py + consec/parser.py
 */

// ── Dockerfile parser (mirrors consec/parser.py → parse_dockerfile) ───────────

function parseDockerfile(content) {
  const info = {
    baseImages: [],
    stages: [],
    runCommands: [],
    exposedPorts: [],
    envVars: [],
    copyAddCommands: [],
    user: null,
    entrypoint: null,
    cmd: null,
    rawContent: content,
  };

  let continuedLine = "";

  for (const rawLine of content.split("\n")) {
    let line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;

    if (line.endsWith("\\")) {
      continuedLine += line.slice(0, -1) + " ";
      continue;
    }

    if (continuedLine) {
      line = continuedLine + line;
      continuedLine = "";
    }

    const upper = line.toUpperCase();

    if (upper.startsWith("FROM ")) {
      const parts = line.split(/\s+/);
      const image = parts[1] || "unknown";
      info.baseImages.push(image);
      const asMatch = line.match(/\bAS\b\s+(\S+)/i);
      if (asMatch) info.stages.push(asMatch[1]);
    } else if (upper.startsWith("RUN ")) {
      info.runCommands.push(line.slice(4).trim());
    } else if (upper.startsWith("EXPOSE ")) {
      const ports = line.slice(7).trim().split(/\s+/);
      info.exposedPorts.push(...ports);
    } else if (upper.startsWith("ENV ")) {
      info.envVars.push(line.slice(4).trim());
    } else if (upper.startsWith("COPY ") || upper.startsWith("ADD ")) {
      info.copyAddCommands.push(line);
    } else if (upper.startsWith("USER ")) {
      info.user = line.slice(5).trim();
    } else if (upper.startsWith("ENTRYPOINT ")) {
      info.entrypoint = line.slice(11).trim();
    } else if (upper.startsWith("CMD ")) {
      info.cmd = line.slice(4).trim();
    }
  }

  info.runsAsRoot = info.user === null || ["", "root", "0"].includes(info.user.trim());
  info.hasHealthcheck = info.rawContent.includes("HEALTHCHECK");

  return info;
}

// ── Security rules (mirrors consec/rules.py) ─────────────────────────────────

const SENSITIVE_ENV_RE = /(PASSWORD|SECRET|TOKEN|API_KEY|PRIVATE_KEY|AWS_ACCESS|AWS_SECRET)/i;
const PIPE_TO_SHELL_RE = /(curl|wget)\s+.*\|\s*(sh|bash|zsh|dash)/i;

function checkUnpinnedBaseImage(info) {
  const findings = [];
  for (const image of info.baseImages) {
    if (image === "scratch") continue;
    if (image.includes("@sha256:")) continue;
    if (!image.includes(":") || image.endsWith(":latest")) {
      findings.push({
        rule: "CSC-001",
        sev: "HIGH",
        issue: `Unpinned base image — FROM ${image}`,
        fix: `Pin to a specific version, e.g. FROM ${image.split(":")[0]}:3.19-alpine`,
        description:
          "Using ':latest' or an untagged image means builds are not reproducible and may pull in unexpected changes or vulnerabilities.",
      });
    }
  }
  return findings;
}

function checkRootUser(info) {
  if (!info.runsAsRoot) return [];
  return [
    {
      rule: "CSC-002",
      sev: "HIGH",
      issue: "Container runs as root — no USER directive",
      fix: "Add USER 1000 after installing dependencies",
      description:
        "No USER directive found, or USER is set to root. A compromised container running as root gives attackers full host access.",
    },
  ];
}

function checkMissingHealthcheck(info) {
  if (info.hasHealthcheck) return [];
  return [
    {
      rule: "CSC-003",
      sev: "MEDIUM",
      issue: "Missing HEALTHCHECK instruction",
      fix: "Add: HEALTHCHECK --interval=30s CMD curl -f http://localhost/ || exit 1",
      description:
        "Without a HEALTHCHECK, Docker has no way to know if the process inside the container is actually healthy.",
    },
  ];
}

function checkCopyAll(info) {
  const findings = [];
  for (const cmd of info.copyAddCommands) {
    const parts = cmd.split(/\s+/);
    if (parts.length >= 2 && (parts[1] === "." || parts[1] === "./")) {
      findings.push({
        rule: "CSC-004",
        sev: "MEDIUM",
        issue: `Broad source copy — ${cmd}`,
        fix: "Use .dockerignore + copy specific paths",
        description:
          "Copying the entire build context may include secrets, .git directories, or development files in the final image.",
      });
    }
  }
  return findings;
}

function checkAptCache(info) {
  const findings = [];
  for (const cmd of info.runCommands) {
    if (cmd.includes("apt-get update") && !cmd.includes("rm -rf /var/lib/apt/lists")) {
      findings.push({
        rule: "CSC-005",
        sev: "LOW",
        issue: "apt cache not cleaned after install",
        fix: "Chain cleanup: RUN apt-get update && apt-get install -y pkg && rm -rf /var/lib/apt/lists/*",
        description:
          "Running apt-get update without cleaning /var/lib/apt/lists/* in the same RUN layer bloats the image.",
      });
    }
  }
  return findings;
}

function checkSecretsInEnv(info) {
  const findings = [];
  for (const env of info.envVars) {
    const key = env.split("=")[0].trim();
    if (SENSITIVE_ENV_RE.test(key)) {
      findings.push({
        rule: "CSC-006",
        sev: "HIGH",
        issue: `Possible secret in ENV — ${key}`,
        fix: "Use Docker secrets, build-time --secret mounts, or runtime env vars",
        description:
          "Hardcoding secrets in ENV makes them visible in the image metadata (docker inspect) and build logs.",
      });
    }
  }
  return findings;
}

function checkAddMisuse(info) {
  const findings = [];
  for (const cmd of info.copyAddCommands) {
    if (!cmd.toUpperCase().startsWith("ADD ")) continue;
    const parts = cmd.split(/\s+/);
    if (parts.length >= 2) {
      const src = parts[1];
      if (
        !src.startsWith("http://") &&
        !src.startsWith("https://") &&
        !src.match(/\.(tar|tar\.gz|tgz|tar\.bz2|tar\.xz)$/)
      ) {
        findings.push({
          rule: "CSC-007",
          sev: "LOW",
          issue: `ADD used instead of COPY — ${cmd}`,
          fix: `Replace with: COPY ${parts.slice(1).join(" ")}`,
          description:
            "ADD has extra features (URL fetching, auto-extraction) that make behavior less predictable. COPY is preferred.",
        });
      }
    }
  }
  return findings;
}

function checkSshPort(info) {
  if (!info.exposedPorts.includes("22")) return [];
  return [
    {
      rule: "CSC-008",
      sev: "MEDIUM",
      issue: "SSH port (22) exposed",
      fix: "Remove 'EXPOSE 22' — use docker exec for debugging",
      description:
        "Exposing SSH inside a container is an anti-pattern. Containers should be treated as immutable.",
    },
  ];
}

function checkPipeToShell(info) {
  const findings = [];
  for (const cmd of info.runCommands) {
    if (PIPE_TO_SHELL_RE.test(cmd)) {
      findings.push({
        rule: "CSC-009",
        sev: "MEDIUM",
        issue: `Pipe-to-shell detected — ${cmd.slice(0, 60)}`,
        fix: "Download → verify sha256 → execute",
        description:
          "Piping a remote script directly into a shell (curl|sh) runs arbitrary code without verification.",
      });
    }
  }
  return findings;
}

function checkNoMultistage(info) {
  if (info.baseImages.length > 1) return [];
  if (info.baseImages.length === 1 && info.baseImages[0] === "scratch") return [];
  return [
    {
      rule: "CSC-010",
      sev: "LOW",
      issue: "No multi-stage build",
      fix: "Use multi-stage builds: FROM golang:1.22 AS builder ... FROM distroless/static ...",
      description:
        "A single-stage build ships compilers, build tools, and intermediate files in the final image, increasing attack surface.",
    },
  ];
}

// ── Public API ────────────────────────────────────────────────────────────────

/**
 * Analyze a Dockerfile string and return all security findings.
 * Mirrors `consec check <dockerfile>` exactly.
 *
 * @param {string} dockerfileContent — raw Dockerfile text
 * @returns {{ findings: Array, info: Object }} — findings + parsed info
 */
export function checkDockerfile(dockerfileContent) {
  const info = parseDockerfile(dockerfileContent);

  const findings = [
    ...checkUnpinnedBaseImage(info),
    ...checkRootUser(info),
    ...checkMissingHealthcheck(info),
    ...checkCopyAll(info),
    ...checkAptCache(info),
    ...checkSecretsInEnv(info),
    ...checkAddMisuse(info),
    ...checkSshPort(info),
    ...checkPipeToShell(info),
    ...checkNoMultistage(info),
  ];

  return { findings, info };
}

/**
 * Parse a Trivy JSON scan report and extract CVE data in the format the UI expects.
 *
 * @param {string} jsonString — raw JSON string from Trivy or `consec export --format json`
 * @returns {{ cves: Array, meta: Object }} — CVEs in UI format + metadata
 */
export function parseScanJSON(jsonString) {
  const data = JSON.parse(jsonString);

  // Handle consec export format
  if (data.vulnerabilities && Array.isArray(data.vulnerabilities)) {
    const cves = data.vulnerabilities.map((v) => ({
      id: v.cve_id,
      sev: v.severity,
      pkg: v.package,
      inst: v.installed_version,
      fixed: v.fixed_version || "—",
      title: v.title || "",
    }));
    return {
      cves,
      meta: {
        artifactName: data.artifact_name || "Unknown",
        total: data.total_vulnerabilities || cves.length,
        source: "consec export",
      },
    };
  }

  // Handle raw Trivy JSON format
  if (data.Results && Array.isArray(data.Results)) {
    const cves = [];
    for (const result of data.Results) {
      if (result.Vulnerabilities) {
        for (const v of result.Vulnerabilities) {
          cves.push({
            id: v.VulnerabilityID,
            sev: v.Severity,
            pkg: v.PkgName,
            inst: v.InstalledVersion,
            fixed: v.FixedVersion || "—",
            title: v.Title || "",
          });
        }
      }
    }
    return {
      cves,
      meta: {
        artifactName: data.ArtifactName || "Unknown",
        total: cves.length,
        source: "Trivy scan",
      },
    };
  }

  throw new Error("Unrecognized JSON format — expected Trivy or consec export output");
}

// All 10 rule definitions for the rules grid
export const ALL_RULES = [
  ["CSC-001", "Unpinned base image"],
  ["CSC-002", "Runs as root"],
  ["CSC-003", "Missing HEALTHCHECK"],
  ["CSC-004", "Broad source copy"],
  ["CSC-005", "apt cache not cleaned"],
  ["CSC-006", "Secrets in ENV"],
  ["CSC-007", "ADD misuse"],
  ["CSC-008", "SSH port exposed"],
  ["CSC-009", "Pipe-to-shell"],
  ["CSC-010", "No multi-stage build"],
];
