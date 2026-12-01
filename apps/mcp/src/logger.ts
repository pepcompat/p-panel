import { redactPatterns } from '@ppanel/shared-contracts';

/**
 * Structured JSON logs (COMPATTANA): { level, message, timestamp, requestId?, correlationId?, ... }.
 * Tokens never reach a log line: callers never pass them, keys that look like credentials are dropped,
 * and the serialized line goes through the shared redaction patterns (bearer/JWT/…) as a last guard.
 */
export type LogLevel = 'debug' | 'info' | 'warn' | 'error' | 'fatal';
const ORDER: Record<LogLevel, number> = { debug: 10, info: 20, warn: 30, error: 40, fatal: 50 };

const SENSITIVE_KEY = /(authorization|token|secret|password|cookie|credential|assertion)/i;

export interface LogSink {
  write(line: string): void;
}

export class Logger {
  constructor(
    private readonly level: LogLevel = 'info',
    private readonly sink: LogSink = { write: (l) => process.stdout.write(l + '\n') },
    private readonly base: Record<string, unknown> = {},
  ) {}

  child(fields: Record<string, unknown>): Logger {
    return new Logger(this.level, this.sink, { ...this.base, ...fields });
  }

  debug(message: string, fields?: Record<string, unknown>): void {
    this.log('debug', message, fields);
  }
  info(message: string, fields?: Record<string, unknown>): void {
    this.log('info', message, fields);
  }
  warn(message: string, fields?: Record<string, unknown>): void {
    this.log('warn', message, fields);
  }
  error(message: string, fields?: Record<string, unknown>): void {
    this.log('error', message, fields);
  }
  fatal(message: string, fields?: Record<string, unknown>): void {
    this.log('fatal', message, fields);
  }

  log(level: LogLevel, message: string, fields?: Record<string, unknown>): void {
    if (ORDER[level] < ORDER[this.level]) return;
    const entry: Record<string, unknown> = {
      level,
      message,
      timestamp: new Date().toISOString(),
      ...scrub(this.base),
      ...scrub(fields ?? {}),
    };
    let line: string;
    try {
      line = JSON.stringify(entry);
    } catch {
      line = JSON.stringify({ level, message, timestamp: entry.timestamp });
    }
    this.sink.write(redactPatterns(line));
  }
}

function scrub(fields: Record<string, unknown>, depth = 0): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(fields)) {
    if (SENSITIVE_KEY.test(k) && !/^(tokenJti|tokenType|scopes?)$/.test(k)) {
      out[k] = '[REDACTED]';
    } else if (v instanceof Error) {
      out[k] = { name: v.name, message: v.message, stack: v.stack };
    } else if (v && typeof v === 'object' && !Array.isArray(v) && depth < 4) {
      out[k] = scrub(v as Record<string, unknown>, depth + 1);
    } else {
      out[k] = v;
    }
  }
  return out;
}
