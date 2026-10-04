/**
 * Offset <-> line mapping over one file.
 *
 * Built once in O(n) by recording every line start; each lookup is a binary
 * search, O(log n). Detection and diff composition hit this hundreds of times
 * per file, so the naive `slice(0, i).split('\n').length` (O(n) per call) is
 * avoided on purpose.
 */
export class LineIndex {
  private readonly starts: number[];

  constructor(private readonly text: string) {
    const starts = [0];
    for (let i = 0; i < text.length; i++) {
      if (text.charCodeAt(i) === 10) starts.push(i + 1);
    }
    this.starts = starts;
  }

  get lineCount(): number {
    return this.starts.length;
  }

  /** 1-based line that contains `offset`. */
  lineOf(offset: number): number {
    const o = Math.max(0, Math.min(offset, this.text.length));
    let lo = 0;
    let hi = this.starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (this.starts[mid] <= o) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  }

  /** Offset of the first character of a 1-based line. */
  startOf(line: number): number {
    return this.starts[this.clamp(line) - 1];
  }

  /** Offset just past the last character of a line, excluding `\n` and `\r`. */
  endOf(line: number): number {
    const l = this.clamp(line);
    let end = l < this.starts.length ? this.starts[l] - 1 : this.text.length;
    if (end > this.starts[l - 1] && this.text.charCodeAt(end - 1) === 13) end -= 1;
    return end;
  }

  lineText(line: number): string {
    return this.text.slice(this.startOf(line), this.endOf(line));
  }

  private clamp(line: number): number {
    return Math.max(1, Math.min(line, this.starts.length));
  }
}
