import { describe, expect, it } from 'vitest';
import page from '../index.html?raw';
import readme from '../README.md?raw';
import main from './main.ts?raw';
import { READING_DATA, READING_LIST, withReading } from './reading';

/** The names the notes give to the parts of the page, and the element id of each part. */
const PARTS: Readonly<Record<string, string>> = {
  'Access-pattern problem': 'ex0',
  'Path ORAM tree and walkthrough': 'ex1',
  'Path versus hierarchy': 'ex5',
  'Distrustful clients': 'ex6',
  Challenge: 'challenge',
  'Security caveats': 'caveats',
};

function generatedBlock(text: string): string {
  const start = text.indexOf('<!-- BEGIN GENERATED FURTHER READING -->');
  const end = text.indexOf('<!-- END GENERATED FURTHER READING -->');
  expect(start).toBeGreaterThan(-1);
  expect(end).toBeGreaterThan(start);
  return text.slice(start, end);
}

describe('Further reading data', () => {
  it('pins the eight verified DOI records, catalog IDs and check dates in order', () => {
    expect(READING_LIST.map((record) => record.doi)).toEqual([
      '10.1145/3177872',
      '10.1145/233551.233553',
      '10.1007/978-3-319-96881-0_18',
      '10.1007/978-3-319-61204-1_32',
      '10.3233/jcs-171030',
      '10.1007/978-3-030-77883-5_12',
      '10.1007/978-3-319-45744-4_17',
      '10.1109/tifs.2022.3155274',
    ]);
    expect(READING_LIST).toHaveLength(8);
    expect(READING_LIST.map((record) => record.catalogId)).toEqual([
      'CL266', 'CL18631', 'CL4503', 'CL4519', 'CL4533', 'CL503', 'EP2016-0678', 'CL26331',
    ]);
    expect(READING_LIST.map((record) => record.checkedUtc)).toEqual([
      '2026-12-12', '2026-12-12', '2026-12-12', '2026-12-12', '2026-12-12', '2026-12-24', '2026-12-24', '2026-12-24',
    ]);
  });

  it('names only real page or Challenge regions', () => {
    const named = new Set<string>();
    for (const record of READING_LIST) {
      for (const name of record.label.split(', ')) {
        named.add(name);
        expect(record.note).toContain(`${name}: `);
      }
    }
    expect([...named].sort()).toEqual(Object.keys(PARTS).sort());
    for (const id of Object.values(PARTS)) expect(main).toContain(`id="${id}"`);
  });

  it('renders every DOI as matching visible doi text', () => {
    const markup = generatedBlock(page);
    expect(markup).toContain('>Further reading</h2>');
    for (const record of READING_LIST) {
      expect(markup).toContain(`href="https://doi.org/${record.doi}"`);
      expect(markup).toContain(`>doi:${record.doi}</a>`);
    }
  });

  it('keeps the README source list rendered from the same data', () => {
    const block = generatedBlock(readme);
    for (const record of READING_LIST) {
      expect(block).toContain(`- **${record.label}.** ${record.citation} [doi:${record.doi}](https://doi.org/${record.doi}). ${record.note}`);
    }
  });

  it('gives the Challenge cards the citation, link and note sentence of two entries', () => {
    const card = withReading('challenge', { construction: '', game: '', budget: '', predict: '' });
    const [path, origin] = READING_DATA.exhibits.challenge;
    expect(READING_LIST[0]!.note).toContain(`Challenge: ${path.why}`);
    expect(READING_LIST[1]!.note).toContain(`Challenge: ${origin.why}`);
    expect(card.notes).toEqual([
      'Read: Emil Stefanov, Marten van Dijk, Elaine Shi, T.-H. Hubert Chan, Christopher Fletcher, Ling Ren, Xiangyao Yu and Srinivas Devadas, “Path ORAM: An Extremely Simple Oblivious RAM Protocol,” Journal of the ACM, vol. 65, no. 4, 2018, pp. 1–26. Read how one access reads the path to the block’s leaf and then moves the block to a new random leaf. This is why, in the Path ORAM game, the paths do not depend on which blocks you read.',
      'Read: Oded Goldreich and Rafail Ostrovsky, “Software protection and simulation on oblivious RAMs,” Journal of the ACM, vol. 43, no. 3, 1996, pp. 431–473. Its abstract defines an oblivious machine: the sequence in which it accesses memory locations is equivalent for any two inputs with the same running time. This is why both of your schedules must have the same length.',
    ]);
    expect(card.links).toEqual([
      { href: 'https://doi.org/10.1145/3177872', label: 'Stefanov et al. (2018), via its DOI' },
      { href: 'https://doi.org/10.1145/233551.233553', label: 'Goldreich and Ostrovsky (1996), via its DOI' },
    ]);
  });
});
