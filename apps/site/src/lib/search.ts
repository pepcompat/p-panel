import type { Doc } from './docs';

export interface SearchHit {
  doc: Doc;
  /** Heading the query matched, if the best match was a heading. */
  heading?: { text: string; id: string };
  score: number;
}

function norm(s: string): string {
  return s.toLowerCase().normalize('NFKD');
}

/** Client-side search over titles, descriptions, sections and h2/h3 headings. Every term must match. */
export function searchDocs(pages: Doc[], query: string, limit = 12): SearchHit[] {
  const terms = norm(query).split(/\s+/).filter(Boolean);
  if (terms.length === 0) return [];
  const hits: SearchHit[] = [];

  for (const doc of pages) {
    const title = norm(doc.title);
    const desc = norm(doc.description);
    const headings = doc.headings.map((h) => ({ h, text: norm(h.text) }));
    const all = [
      title,
      desc,
      norm(doc.section),
      norm(doc.slug),
      ...headings.map((x) => x.text),
    ].join('\n');
    if (!terms.every((t) => all.includes(t))) continue;

    let score = 0;
    for (const t of terms) {
      if (title.startsWith(t)) score += 12;
      else if (title.includes(t)) score += 8;
      if (desc.includes(t)) score += 3;
    }
    let heading: SearchHit['heading'];
    if (!terms.every((t) => title.includes(t))) {
      const best = headings.find((x) => terms.every((t) => x.text.includes(t)));
      if (best) {
        heading = { text: best.h.text, id: best.h.id };
        score += 5;
      }
    }
    hits.push({ doc, heading, score });
  }
  return hits
    .sort((a, b) => b.score - a.score || a.doc.title.length - b.doc.title.length)
    .slice(0, limit);
}
