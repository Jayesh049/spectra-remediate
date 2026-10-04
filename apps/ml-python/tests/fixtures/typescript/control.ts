export function classify(score: number): string {
  if (score > 90) {
    return "high";
  }
  switch (score % 2) {
    case 0:
      return "even";
  }
  return "odd";
}

class Repo {
  constructor(private readonly db: Db) {}

  async load(id: string): Promise<Row | null> {
    try {
      return await this.db.get(id);
    } finally {
      this.db.release();
    }
  }
}

const double = (n: number): number => n * 2;
