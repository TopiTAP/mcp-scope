const SECRET_KEY = /(?:authorization|proxy-authorization|api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|client[_-]?secret|password|passwd|credential|private[_-]?key|secret|token)$/i;
const SECRET_KEY_IN_TEXT = /(?:^|[^a-z0-9])(?:api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|client[_-]?secret|password|passwd|credential|private[_-]?key|secret|token)(?:$|[^a-z0-9])/i;
const SECRET_VALUE = /\b(?:sk-[A-Za-z0-9_-]{12,}|sk-ant-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[A-Z0-9]{16})\b/g;

function redactUrl(raw: string): string {
  try {
    const url = new URL(raw);
    if (url.username) url.username = '[REDACTED]';
    if (url.password) url.password = '[REDACTED]';
    for (const key of [...url.searchParams.keys()]) {
      if (SECRET_KEY_IN_TEXT.test(key)) url.searchParams.set(key, '[REDACTED]');
    }
    return url.toString();
  } catch {
    return raw;
  }
}

/** Redacts common credentials before untrusted diagnostics or metadata reach a report. */
export function redactSensitiveText(input: string): string {
  return input
    .replace(/\b(Bearer|Basic)\s+[^\s,;"']+/gi, '$1 [REDACTED]')
      .replace(/((?:api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|client[_-]?secret|password|passwd|credential|private[_-]?key|secret|token)\s*[=:]\s*)(?:"[^"]*"|'[^']*'|[^\s,;&]+)/gi, '$1[REDACTED]')
    .replace(/https?:\/\/[^\s"'<>]+/gi, redactUrl)
    .replace(SECRET_VALUE, '[REDACTED]');
}

export function redactSensitiveData<T>(value: T): T {
  const visit = (input: unknown, key?: string): unknown => {
    if (typeof input === 'string') return key && SECRET_KEY.test(key) ? '[REDACTED]' : redactSensitiveText(input);
    if (Array.isArray(input)) return input.map((entry) => visit(entry));
    if (input && typeof input === 'object') {
      return Object.fromEntries(Object.entries(input).map(([childKey, child]) => [
      childKey,
        SECRET_KEY.test(childKey) ? (child === undefined ? child : '[REDACTED]') : visit(child, childKey),
      ]));
    }
    return input;
  };
  return visit(value) as T;
}
