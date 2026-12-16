/**
 * 시냅스 보안 방화벽 통합 파사드 (Synapse Guard Unified Façade)
 */
import { SecretShield } from "./secretShield";
import { VulnerabilityGuard } from "./vulnerabilityGuard";
import { VaultSanitizer } from "./vaultSanitizer";
import { auditLanguagePitfalls } from "./languagePitfalls";
import type { GuardConfig } from "./config";
import type { GuardAuditReport, SecurityViolation } from "./types";

const TIME_SAMPLE_MASK = 63;

export class SynapseGuard {
  public readonly secretShield: SecretShield;
  public readonly vulnGuard: VulnerabilityGuard;
  public readonly sanitizer: VaultSanitizer;
  private cachedNowMs = Date.now();
  private auditCallCounter = 0;

  constructor(private readonly config: GuardConfig = {}) {
    this.secretShield = new SecretShield(config);
    this.vulnGuard = new VulnerabilityGuard();
    this.sanitizer = new VaultSanitizer();
  }

  private getNowMs(): number {
    if ((this.auditCallCounter++ & TIME_SAMPLE_MASK) === 0) {
      this.cachedNowMs = Date.now();
    }
    return this.cachedNowMs;
  }

  /**
   * 소스 코드 종합 보안 감사 (단일 패스 융합 스캐너 + 비트마스크 힌트)
   */
  public auditSource(code: string, fileName = "source.ts"): GuardAuditReport {
    const patternMask = this.secretShield.getPatternHintMask(code);
    const hasSecretCandidate = patternMask !== 0 || this.secretShield.hasAssignKeyword(code);
    const hasVulnCandidate = this.vulnGuard.hasCandidate(code);
    let violations: SecurityViolation[];

    if (!hasSecretCandidate && !hasVulnCandidate) {
      violations = [];
    } else if (hasSecretCandidate && hasVulnCandidate) {
      violations = [];
      let lineStart = 0;
      let lineNum = 1;
      const len = code.length;

      let activePatternMask = patternMask;
      let scanSecrets = true;

      while (lineStart <= len) {
        const nlIdx = code.indexOf("\n", lineStart);
        let lineEnd = nlIdx === -1 ? len : nlIdx;
        let start = lineStart;
        while (start < lineEnd) {
          const ch = code.charCodeAt(start);
          if (ch === 32 || ch === 9 || ch === 13) start++;
          else break;
        }
        while (lineEnd > start) {
          const ch = code.charCodeAt(lineEnd - 1);
          if (ch === 32 || ch === 9 || ch === 13) lineEnd--;
          else break;
        }
        if (start < lineEnd) {
          const line = code.slice(start, lineEnd);
          const matchedSecret = scanSecrets
            ? this.secretShield.scanLine(
                line,
                lineNum,
                fileName,
                violations,
                true,
                activePatternMask
              )
            : false;
          if (matchedSecret && nlIdx !== -1) {
            if ((activePatternMask & 4) !== 0 && code.indexOf("gh", nlIdx + 1) === -1) {
              activePatternMask &= ~4;
            }
            if (
              activePatternMask === 0 &&
              !this.secretShield.hasAssignKeywordFrom(code, nlIdx + 1)
            ) {
              scanSecrets = false;
            }
          }
          if (!matchedSecret || line.includes("+") || line.includes("(")) {
            this.vulnGuard.scanLine(line, lineNum, fileName, violations);
          }
        }
        if (nlIdx === -1) break;
        lineStart = nlIdx + 1;
        lineNum++;
      }
    } else if (hasSecretCandidate) {
      violations = this.secretShield.scanText(code, fileName);
    } else {
      violations = this.vulnGuard.scanCode(code, fileName);
    }

    return {
      ok: violations.length === 0,
      totalViolations: violations.length,
      violations,
      timestampMs: this.getNowMs(),
    };
  }

  /**
   * 마크다운 볼트 문서 보안 검증 및 정화
   */
  public auditAndSanitizeVault(
    content: string,
    docPath = "document.md"
  ): { cleanContent: string; report: GuardAuditReport } {
    const { cleanContent, violations: xssViolations } = this.sanitizer.sanitizeMarkdown(
      content,
      docPath
    );

    const secretViolations = this.secretShield.scanText(content, docPath);
    let allViolations: SecurityViolation[];
    if (secretViolations.length === 0) {
      allViolations = xssViolations;
    } else if (xssViolations.length === 0) {
      allViolations = secretViolations;
    } else {
      secretViolations.push(...xssViolations);
      allViolations = secretViolations;
    }

    const report: GuardAuditReport = {
      ok: allViolations.length === 0,
      totalViolations: allViolations.length,
      violations: allViolations,
      timestampMs: this.getNowMs(),
    };

    return { cleanContent, report };
  }

  /**
   * 엄격 보안 검사 (위반 발견 시 예외 즉시 발생)
   */
  public assertClean(code: string, fileName = "source.ts"): void {
    const report = this.auditSource(code, fileName);
    if (!report.ok) {
      const msgs = report.violations.map((v) => `[${v.severity}] ${v.description} (줄: ${v.line ?? 1})`).join(", ");
      throw new Error(`[SynapseGuard] 보안 검증 실패 (${fileName}): ${msgs}`);
    }
  }

  /**
   * 단일 텍스트 내 시크릿 포함 여부 고속 스캔 (SynapseOptic 연동 호환)
   */
  public scanSecret(text: string): { hasSecret: boolean; match?: string } {
    const violations = this.secretShield.scanText(text);
    if (violations.length > 0) {
      return { hasSecret: true, match: violations[0].maskedSnippet || violations[0].description };
    }
    return { hasSecret: false };
  }

  /**
   * TypeScript / Rust 언어 자체 구조적 취약점(프로토타입 오염·as any·ReDoS / unsafe·as 정수캐스팅·unwrap) 감사
   */
  public auditLanguagePitfalls(code: string, fileName = "source.ts"): GuardAuditReport {
    return auditLanguagePitfalls(code, fileName);
  }
}

export * from "./config";
export * from "./types";
export * from "./secretShield";
export * from "./vulnerabilityGuard";
export * from "./vaultSanitizer";
export * from "./actionAuditor";
export * from "./policy";
export * from "./languagePitfalls";
