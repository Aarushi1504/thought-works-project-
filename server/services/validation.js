// Input validation, target type classification, and untrusted webpage sanitization.

const CVE_REGEX = /^CVE-\d{4}-\d{4,}$/i;
const IPV4_REGEX = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
const IPV6_REGEX = /^([0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}$/i;
const DOMAIN_REGEX = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

export function detectAndValidateTarget(rawTarget, requestedType) {
  const trimmed = String(rawTarget || '').trim();
  if (!trimmed) {
    return { valid: false, error: 'Target identifier is required.' };
  }
  if (trimmed.length > 512) {
    return { valid: false, error: 'Target identifier exceeds maximum allowed length (512 chars).' };
  }

  let detectedType = null;
  let normalized = trimmed;

  if (CVE_REGEX.test(trimmed)) {
    detectedType = 'cve';
    normalized = trimmed.toUpperCase();
  } else if (IPV4_REGEX.test(trimmed) || IPV6_REGEX.test(trimmed)) {
    detectedType = 'ip';
  } else if (/^https?:\/\//i.test(trimmed)) {
    try {
      const parsed = new URL(trimmed);
      if (!['http:', 'https:'].includes(parsed.protocol)) {
        return { valid: false, error: 'Only HTTP and HTTPS URLs are supported.' };
      }
      detectedType = 'url';
      normalized = parsed.toString();
    } catch {
      return { valid: false, error: 'Invalid URL format.' };
    }
  } else if (DOMAIN_REGEX.test(trimmed)) {
    detectedType = 'domain';
    normalized = trimmed.toLowerCase();
  } else {
    return {
      valid: false,
      error:
        'Unrecognized target format. Enter a valid CVE ID (e.g. CVE-2021-44228), Domain (e.g. example.com), URL (https://...), or IPv4/IPv6 address.',
    };
  }

  if (requestedType && requestedType !== 'auto' && requestedType !== detectedType) {
    return {
      valid: false,
      error: `Input "${trimmed}" looks like a ${detectedType.toUpperCase()}, not a ${requestedType.toUpperCase()}.`,
    };
  }

  return {
    valid: true,
    type: detectedType,
    target: normalized,
  };
}

// Strip instruction-like patterns from untrusted scraped webpage strings.
const INJECTION_PATTERNS = [
  /ignore\s+(all\s+)?(previous|prior|above)\s+instructions?/gi,
  /system\s*prompt/gi,
  /you\s+are\s+now\s+/gi,
  /disregard\s+(all\s+)?rules/gi,
  /<\/?(?:system|assistant|user|instruction)[^>]*>/gi,
];

export function sanitizeUntrustedString(value, maxLen = 2000) {
  if (value === null || value === undefined) return null;
  let text = String(value).replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, ' ').trim();
  for (const pattern of INJECTION_PATTERNS) {
    text = text.replace(pattern, '[REDACTED_UNTRUSTED_DIRECTIVE]');
  }
  if (text.length > maxLen) {
    text = `${text.slice(0, maxLen)}…`;
  }
  return text;
}

export function sanitizeUntrustedData(input, depth = 0) {
  if (depth > 6) return null;
  if (input === null || input === undefined) return null;
  if (typeof input === 'string') return sanitizeUntrustedString(input);
  if (typeof input === 'number' || typeof input === 'boolean') return input;
  if (Array.isArray(input)) {
    return input.slice(0, 50).map((item) => sanitizeUntrustedData(item, depth + 1));
  }
  if (typeof input === 'object') {
    const clean = {};
    for (const [k, v] of Object.entries(input).slice(0, 40)) {
      clean[sanitizeUntrustedString(k, 100)] = sanitizeUntrustedData(v, depth + 1);
    }
    return clean;
  }
  return null;
}
