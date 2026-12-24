import {
  withReadingNotes,
  type ReadingData,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';
import readingList from './reading.json';

/** One record of src/reading.json, the page's Further reading list. That list is written into
 * index.html and README.md by scripts/reading-sync.mjs (npm run reading:write).
 * Relevant library sections were read before the first five notes were written. The first five DOIs
 * were verified against Crossref on 12 December 2026, the three added on 24 December 2026 against
 * OpenAlex (docs/doi-verification.json). */
export interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string;
  readonly catalogId: string;
  readonly checkedUtc: string;
  readonly note: string;
}

export const READING_LIST: readonly ReadingRecord[] = readingList;

/** The Challenge cards cite two sources from inside their own panel: the Further reading entry
 * with this DOI, under the short name that the card's link shows. */
function paperFromList(doi: string, short: string): ReadingPaper {
  const record = READING_LIST.find((entry) => entry.doi === doi);
  if (!record) throw new Error(`The Challenge cites ${doi}, which is not in src/reading.json.`);
  return {
    doi: record.doi,
    cite: record.citation.replace(/\.$/, ''),
    short,
    library: record.catalogId,
    checkedUtc: record.checkedUtc,
  };
}

/** The cards' own sentences. The same sentences stand after "Challenge:" in those entries' notes
 * in src/reading.json. */
export const READING_DATA = {
  papers: {
    path: paperFromList('10.1145/3177872', 'Stefanov et al. (2018)'),
    origin: paperFromList('10.1145/233551.233553', 'Goldreich and Ostrovsky (1996)'),
  },
  exhibits: {
    challenge: [
      { paper: 'path', why: 'Read how one access reads the path to the block’s leaf and then moves the block to a new random leaf. This is why, in the Path ORAM game, the paths do not depend on which blocks you read.' },
      { paper: 'origin', why: 'Its abstract defines an oblivious machine: the sequence in which it accesses memory locations is equivalent for any two inputs with the same running time. This is why both of your schedules must have the same length.' },
    ],
  },
  labels: { challenge: 'Challenge' },
} as const satisfies ReadingData;

export function withReading(id: keyof typeof READING_DATA.exhibits, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(READING_DATA, id, card);
}
