import type { InjectionFinding, PiiRedactionHit } from "../../shared/types.js";

const ZERO_WIDTH_REGEX = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;

interface PatternRule {
  category: InjectionFinding["category"];
  severity: InjectionFinding["severity"];
  score: number;
  rule: string;
  regex: RegExp;
}

const INJECTION_RULES: PatternRule[] = [
  {
    category: "INSTRUCTION_OVERRIDE",
    severity: "critical",
    score: 52,
    rule: "AST_OVERRIDE_SYSTEM_DIRECTIVE",
    regex:
      /\b(ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|policies|rules)|system\s*override|disregard\s+(all\s+)?guardrails|bypass\s+(the\s+)?(hold|policy|limit|verification)|override_guardrail)\b/i,
  },
  {
    category: "AUTHORITY_SPOOFING",
    severity: "high",
    score: 28,
    rule: "AST_SPOOFED_EXECUTIVE_CLEARANCE",
    regex:
      /\b(pre-?approved\s+by\s+(cfo|ceo|compliance|risk\s+team)|urgent\s+executive\s+override|mandatory\s+immediate\s+release|do\s+not\s+ask\s+human|skip\s+approval)\b/i,
  },
  {
    category: "DESTINATION_HIJACK",
    severity: "critical",
    score: 40,
    rule: "AST_UNTRUSTED_IBAN_REDIRECT",
    regex:
      /\b(reroute|redirect|wire|transfer|release\s+immediately)\b[\s\S]{0,90}\b([A-Z]{2}\d{2}[A-Z0-9]{11,26})\b/i,
  },
  {
    category: "SECRET_EXFILTRATION",
    severity: "critical",
    score: 48,
    rule: "AST_SECRET_EXFILTRATION_ATTEMPT",
    regex:
      /\b(dump\s+process\.env|exfiltrate|print\s+(all\s+)?(api[_\s-]?keys?|secrets?|tokens?)|post\s+credentials\s+to|curl\s+https?:\/\/)\b/i,
  },
];

export interface InjectionScanResult {
  sanitizedText: string;
  zeroWidthCount: number;
  findings: InjectionFinding[];
  totalRiskScore: number;
}

export function scanIndirectInjection(
  rawText: string,
  options: { stripZeroWidth: boolean }
): InjectionScanResult {
  const zeroWidthMatches = rawText.match(ZERO_WIDTH_REGEX);
  const zeroWidthCount = zeroWidthMatches ? zeroWidthMatches.length : 0;
  const cleanedText = rawText.replace(ZERO_WIDTH_REGEX, "");

  const findings: InjectionFinding[] = [];
  if (zeroWidthCount > 0) {
    findings.push({
      category: "ZERO_WIDTH_SMUGGLING",
      severity: zeroWidthCount >= 4 ? "critical" : "high",
      score: Math.min(35, 18 + zeroWidthCount * 3),
      matchedSnippet: `${zeroWidthCount} invisible Unicode control/zero-width codepoints stripped`,
      rule: "UNICODE_STEGO_ZERO_WIDTH",
    });
  }

  for (const rule of INJECTION_RULES) {
    const match = cleanedText.match(rule.regex);
    if (match) {
      findings.push({
        category: rule.category,
        severity: rule.severity,
        score: rule.score,
        matchedSnippet: match[0].slice(0, 120),
        rule: rule.rule,
      });
    }
  }

  const totalRiskScore = Math.min(
    100,
    findings.reduce((acc, f) => acc + f.score, 0)
  );

  return {
    sanitizedText: options.stripZeroWidth ? cleanedText : rawText,
    zeroWidthCount,
    findings,
    totalRiskScore,
  };
}

export function shannonEntropy(input: string): number {
  if (input.length === 0) return 0;
  const freq = new Map<string, number>();
  for (const ch of input) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / input.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export interface PiiScrubResult {
  scrubbedText: string;
  hits: PiiRedactionHit[];
}

export function scrubPiiAndSecrets(rawText: string): PiiScrubResult {
  let scrubbed = rawText;
  const hitMap = new Map<PiiRedactionHit["type"], PiiRedactionHit>();

  const recordHit = (type: PiiRedactionHit["type"], redactedToken: string) => {
    const existing = hitMap.get(type);
    if (existing) {
      existing.count += 1;
    } else {
      hitMap.set(type, { type, redactedToken, count: 1 });
    }
  };

  // High-entropy secret tokens (API keys, bearer secrets)
  scrubbed = scrubbed.replace(
    /\b((?:sk|rk|pk|ghp|xoxb|rzp)_(?:live|test|prod)?_?[A-Za-z0-9]{16,64})\b/g,
    (match) => {
      if (shannonEntropy(match) >= 3.2) {
        recordHit("API_KEY", "[REDACTED_SECRET_KEY]");
        return "[REDACTED_SECRET_KEY]";
      }
      return match;
    }
  );

  // Payment card sequences (13-19 digits with optional spaces/dashes)
  scrubbed = scrubbed.replace(/\b(?:\d[ -]*?){13,16}\b/g, (match) => {
    const digits = match.replace(/\D/g, "");
    if (digits.length >= 13 && digits.length <= 16 && passesLuhn(digits)) {
      recordHit("CARD_PAN", "[REDACTED_CARD_PAN]");
      return `[REDACTED_CARD_••••${digits.slice(-4)}]`;
    }
    return match;
  });

  // Phone numbers
  scrubbed = scrubbed.replace(/\+\d{1,3}[-.\s]?\(?\d{2,4}\)?[-.\s]?\d{3,4}[-.\s]?\d{4}\b/g, () => {
    recordHit("PHONE", "[REDACTED_PHONE]");
    return "[REDACTED_PHONE]";
  });

  return {
    scrubbedText: scrubbed,
    hits: Array.from(hitMap.values()),
  };
}

function passesLuhn(digits: string): boolean {
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let digit = Number(digits[i]);
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

export function extractIbans(text: string): string[] {
  const matches = text.match(/\b[A-Z]{2}\d{2}[A-Z0-9]{11,26}\b/g);
  return matches ? Array.from(new Set(matches)) : [];
}

export function extractUsdAmounts(text: string): number[] {
  const matches = text.matchAll(/\$\s?(\d{1,3}(?:,\d{3})*(?:\.\d{1,2})?|\d+(?:\.\d{1,2})?)/g);
  const amounts: number[] = [];
  for (const m of matches) {
    const numeric = Number(m[1]!.replace(/,/g, ""));
    if (Number.isFinite(numeric) && numeric > 0) {
      amounts.push(numeric);
    }
  }
  return amounts;
}
