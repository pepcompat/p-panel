/** Fixed-window-free sliding log limiter per key (small N: 60/min, 10/min). In memory, per MCP replica. */
export class SlidingWindowLimiter {
  private readonly hits = new Map<string, number[]>();

  constructor(
    private readonly limit: number,
    private readonly windowMs = 60_000,
    private readonly now: () => number = Date.now,
  ) {}

  /** Records a hit when allowed. Returns retry-after seconds when refused, else 0. */
  take(key: string): number {
    const t = this.now();
    const from = t - this.windowMs;
    const arr = (this.hits.get(key) ?? []).filter((x) => x > from);
    if (arr.length >= this.limit) {
      this.hits.set(key, arr);
      return Math.max(1, Math.ceil(((arr[0] as number) + this.windowMs - t) / 1000));
    }
    arr.push(t);
    this.hits.set(key, arr);
    if (this.hits.size > 10_000) this.sweep(from);
    return 0;
  }

  private sweep(from: number): void {
    for (const [k, v] of this.hits) if (!v.some((x) => x > from)) this.hits.delete(k);
  }
}
