/**
 * Compounded savings as a percentage of the baseline (original) token count.
 *
 * One definition for every surface: the summary card, the per-session rows and
 * the ATIF savings card all render "saved / baseline × 100". The server's
 * `compounded_savings_rate` divides by the *actual* token count instead, so
 * using it here made a row contradict its own tooltip and exceed 100 %.
 *
 * Non-finite or non-positive inputs resolve to 0 and valid ratios are bounded
 * to [0, 100] so every UI surface and sorter receives a finite percentage.
 */
export function compoundedSavingsRate(
  compoundedSaved: number,
  baselineTokens: number,
): number {
  if (
    !Number.isFinite(baselineTokens)
    || baselineTokens <= 0
    || !Number.isFinite(compoundedSaved)
    || compoundedSaved <= 0
  ) {
    return 0;
  }
  if (compoundedSaved >= baselineTokens) {
    return 100;
  }
  const rate = (compoundedSaved / baselineTokens) * 100;
  return Number.isFinite(rate) ? Math.min(Math.max(rate, 0), 100) : 0;
}
