import { describe, expect, it } from 'vitest';
import { readingEntries, renderReadingSection } from 'crypto-lab-hidden-bit/experiments';
import { READING_DATA } from './reading';

describe('Further reading data', () => {
  it('pins the five verified DOI records in exhibit order', () => {
    expect(Object.values(READING_DATA.papers).map((paper) => paper.doi)).toEqual([
      '10.1145/3177872',
      '10.1145/233551.233553',
      '10.1007/978-3-319-96881-0_18',
      '10.1007/978-3-319-61204-1_32',
      '10.3233/jcs-171030',
    ]);
    expect(readingEntries(READING_DATA)).toHaveLength(5);
  });

  it('names only real page or Challenge regions', () => {
    expect(Object.keys(READING_DATA.exhibits)).toEqual([
      'problem',
      'tree',
      'hierarchy',
      'clients',
      'challenge',
      'caveats',
    ]);
  });

  it('renders every DOI as matching visible doi text', () => {
    const markup = renderReadingSection(READING_DATA);
    for (const paper of Object.values(READING_DATA.papers)) {
      expect(markup).toContain(`href="https://doi.org/${paper.doi}"`);
      expect(markup).toContain(`>doi:${paper.doi}</a>`);
    }
  });
});
