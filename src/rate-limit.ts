/**
 * Rate limiting slows down password guessing and email spamming.
 * The built-in limiter keeps counts in memory, which is right for a single
 * server. If you run several servers behind a load balancer, implement
 * RateLimiter with Redis (or similar) so they share counts.
 */
export interface RateLimiter {
  /** Count one hit for `key`. Returns how long to wait if the limit is exceeded. */
  hit(key: string, limit: number, windowMs: number): Promise<{ allowed: boolean; retryAfterMs: number }>;
  /** Forget a key, e.g. clear failed-login count after a successful login. */
  reset(key: string): Promise<void>;
}

export interface RateRule {
  limit: number;
  windowMs: number;
}

export interface RateLimits {
  /** Login attempts per IP address. */
  loginPerIp: RateRule;
  /** Login attempts per email address (stops slow guessing from many IPs). */
  loginPerEmail: RateRule;
  /** 2FA code attempts per login challenge. */
  twoFactor: RateRule;
  signupPerIp: RateRule;
  /** Verification / reset / change emails sent per address. */
  emailPerAddress: RateRule;
  /** Any other sensitive action (password change, delete...) per user. */
  sensitivePerUser: RateRule;
}

const MIN = 60_000;
export const DEFAULT_RATE_LIMITS: RateLimits = {
  loginPerIp: { limit: 30, windowMs: 15 * MIN },
  loginPerEmail: { limit: 10, windowMs: 15 * MIN },
  twoFactor: { limit: 5, windowMs: 5 * MIN },
  signupPerIp: { limit: 10, windowMs: 60 * MIN },
  emailPerAddress: { limit: 3, windowMs: 15 * MIN },
  sensitivePerUser: { limit: 10, windowMs: 15 * MIN },
};

export class MemoryRateLimiter implements RateLimiter {
  private readonly hits = new Map<string, { count: number; resetAt: number }>();
  private readonly timer: NodeJS.Timeout;

  constructor(private readonly now: () => number = Date.now) {
    // Sweep expired entries every minute so memory can't grow forever.
    this.timer = setInterval(() => {
      const t = this.now();
      for (const [k, v] of this.hits) if (v.resetAt <= t) this.hits.delete(k);
    }, MIN);
    this.timer.unref();
  }

  async hit(key: string, limit: number, windowMs: number) {
    const t = this.now();
    let entry = this.hits.get(key);
    if (!entry || entry.resetAt <= t) {
      entry = { count: 0, resetAt: t + windowMs };
      this.hits.set(key, entry);
    }
    entry.count += 1;
    const allowed = entry.count <= limit;
    return { allowed, retryAfterMs: allowed ? 0 : entry.resetAt - t };
  }

  async reset(key: string) {
    this.hits.delete(key);
  }

  stop() {
    clearInterval(this.timer);
  }
}
