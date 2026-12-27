import type { ScanFinding, ScanReport } from "./scanner.js";
import { SECRET_REGEXES } from "./scanner.js";

export const SEVERITIES = ["low", "medium", "high", "critical"] as const;

export const atLeast = (finding: ScanFinding, threshold: ScanFinding["severity"]) =>
  SEVERITIES.indexOf(finding.severity) >= SEVERITIES.indexOf(threshold);

/** Fixes quote the server's command line, and scan output ends up in CI logs that others can read. */
export function redactSecrets(text: string): string {
  return SECRET_REGEXES.reduce((out, { regex }) => out.replace(new RegExp(regex.source, `${regex.flags}g`), "[REDACTED]"), text);
}

export function redactReport(report: ScanReport): ScanReport {
  return {
    ...report,
    findings: report.findings.map((f) => ({ ...f, message: redactSecrets(f.message), remediation: redactSecrets(f.remediation) })),
    wrapCommands: report.wrapCommands.map(redactSecrets),
  };
}

// Server names come from the pull request, and a raw newline would let one issue its own workflow commands.
const data = (s: string) => s.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
const property = (s: string) => data(s).replace(/:/g, "%3A").replace(/,/g, "%2C");

/** A GitHub Actions annotation, shown on the file in the pull request. */
export const annotation = (level: "error" | "warning", file: string, line: number, title: string, message: string) =>
  `::${level} file=${property(file)},line=${line},title=${property(title)}::${data(message)}`;

export function githubAnnotation(file: string, source: string, finding: ScanFinding, failing: boolean): string {
  const at = finding.server ? source.indexOf(JSON.stringify(finding.server)) : -1;
  const line = at === -1 ? 1 : source.slice(0, at).split("\n").length;
  return annotation(failing ? "error" : "warning", file, line, `Haltwing: ${finding.code}`, `${finding.message} ${finding.remediation}`);
}
