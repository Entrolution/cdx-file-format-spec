/**
 * Checks each disposition in conformance/errors.json against the table of State Machine section
 * 5.4.2, read from the specification itself. A code names its row by quoting it in `dispositionClause`.
 */

import * as fs from 'fs';
import * as path from 'path';

import { DISPOSITIONS, type Disposition, isDisposition, maxDisposition } from './lib/disposition.js';
import { errorVocabulary, type ErrorCodeEntry } from './lib/error-codes.js';

const STATE_MACHINE = path.join(__dirname, '..', 'spec', 'core', '07-state-machine.md');

/** Codes to compare with one column of their row. */
const FROZEN_COLUMN_ONLY = new Set([
  'CDX-E-SIGNATURE-NONE-VALID',
  'CDX-E-SIGNATURE-PROJECTION-MISSING',
  'CDX-E-SIGNATURE-POLICY-ABSENT',
  'CDX-E-REQUIRED-SIGNER-UNSATISFIED',
]);
const DRAFT_COLUMN_ONLY = new Set(['CDX-E-REQUIRED-SIGNER-PENDING']);

/** Codes whose disposition another section states. */
const NOT_IN_TABLE = new Set([
  'CDX-E-CONTENT-PART-UNPARSEABLE',
  'CDX-E-ARCHIVE-DECOMPRESSION-BOMB',
  'CDX-E-ID-COLLISION',
  'CDX-E-FOOTNOTE-REFERENCE-AMBIGUOUS',
]);

/** Codes for which the specification states no disposition. */
const NO_DISPOSITION = new Set([
  'CDX-E-MANIFEST-ID-PENDING',
  'CDX-E-MANIFEST-EXTENSION-DUPLICATE',
  'CDX-E-MANIFEST-PRESENTATION-TYPE-UNKNOWN',
  'CDX-E-MANIFEST-REFERENCE-HASH-CONFLICT',
  'CDX-E-MANIFEST-REQUIRED-SIGNER-SET-INVALID',
  'CDX-E-MANIFEST-REQUIRED-SIGNER-DUPLICATE',
  'CDX-E-MANIFEST-REQUIRED-SIGNER-KIND-AMBIGUOUS',
  'CDX-E-MANIFEST-REQUIRED-SIGNER-ID-MALFORMED',
  'CDX-E-ANCHOR-POSITION-INVALID',
  'CDX-E-ARCHIVE-ENTRY-INTEGRITY-INDETERMINATE',
  'CDX-E-CONFIG-REFERENCE-UNBOUND',
]);

/** Rows for which the vocabulary has no code: how each begins, and its two dispositions. */
const ROWS_WITHOUT_CODE: [string, Disposition | null, Disposition | null][] = [
  ['Unrecognized file or directory in the archive', 'IGNORE', 'IGNORE'],
  ['Unverifiable timestamp', null, null],
  ['A divergent claimed depth or version', 'WARNING', 'WARNING'],
];

interface Row {
  failure: string;
  draft: Disposition | null;
  frozen: Disposition | null;
}

const plain = (text: string): string => text.replace(/[*`]/g, '').replace(/\s+/g, ' ').trim().toLowerCase();

/** The disposition that a cell begins with, or null for one that assigns none. An explanation can follow a dash. */
function dispositionOf(cell: string): Disposition | null {
  const words = cell.split(' — ')[0].match(/\b(?:IGNORE|WARNING|INTEGRITY-ERROR|REJECT)\b/g) ?? [];
  const word = words[0];
  if (word === undefined) return null;
  if (words.length > 1 || !cell.startsWith(word) || !isDisposition(word)) throw new Error(`a cell of section 5.4.2 does not begin with its only disposition: ${cell.slice(0, 80)}`);
  return word;
}

function table(markdown: string): Row[] {
  const lines = markdown.split('\n');
  const header = lines.indexOf('| Failure class | DRAFT / REVIEW | FROZEN / PUBLISHED |');
  if (header === -1) throw new Error('State Machine section 5.4.2 has no disposition table');
  const rows: Row[] = [];
  for (const line of lines.slice(header + 2)) {
    if (!line.startsWith('|')) break;
    const cells = line.split(' | ').map((cell) => cell.replace(/^\||\|$/g, '').trim());
    if (cells.length !== 3) throw new Error(`a row of section 5.4.2 does not have three cells: ${line.slice(0, 80)}`);
    const draft = dispositionOf(cells[1]);
    rows.push({ failure: plain(cells[0]), draft, frozen: cells[2] === 'same' ? draft : dispositionOf(cells[2]) });
  }
  return rows;
}

/** The row text that a `dispositionClause` quotes, which is the parenthesis after the section number, and the disposition that it states at its end. */
function quotedRow(clause: string): { text: string; stated?: string } | null {
  const open = clause.indexOf('section 5.4.2 (');
  if (open === -1) return null;
  const start = open + 'section 5.4.2 ('.length;
  let depth = 1;
  let end = start;
  for (; end < clause.length && depth > 0; end++) {
    if (clause[end] === '(') depth++;
    if (clause[end] === ')') depth--;
  }
  const quote = clause.slice(start, end - 1);
  const stated = / — (IGNORE|WARNING|INTEGRITY-ERROR|REJECT)\b.*$/.exec(quote);
  return { text: plain(quote.slice(0, stated?.index)), stated: stated?.[1] };
}

type Codes = Record<string, ErrorCodeEntry>;
type Column = 'draft' | 'frozen';

/** What is wrong with one code. Adds the columns of the row that it is compared with to `compared`. */
function problemOf(code: string, entry: ErrorCodeEntry, rows: Row[], compared: Map<Row, Set<Column>>): string | null {
  const { disposition, frozenDisposition, dispositionClause = '' } = entry;
  if (!isDisposition(disposition)) {
    if (frozenDisposition !== undefined) return 'has a frozenDisposition and no disposition';
    return NO_DISPOSITION.has(code) ? null : 'has no disposition';
  }
  if (NO_DISPOSITION.has(code)) return 'has a disposition, but is listed as a code that has none';
  if (frozenDisposition !== undefined) {
    if (!isDisposition(frozenDisposition) || frozenDisposition === disposition || maxDisposition([disposition, frozenDisposition]) !== frozenDisposition) {
      return `has the frozenDisposition ${frozenDisposition}, which is not a disposition more severe than ${disposition}`;
    }
  }

  const quote = quotedRow(dispositionClause);
  if (NOT_IN_TABLE.has(code)) {
    if (quote !== null) return 'quotes a row of section 5.4.2, but is listed as a code that has none';
    return frozenDisposition === undefined ? null : 'has a frozenDisposition that no row of section 5.4.2 gives';
  }
  if (quote === null) return 'quotes no row of section 5.4.2';
  if (quote.stated !== undefined && (quote.stated !== disposition || frozenDisposition !== undefined)) return `quotes a row as ${quote.stated}`;
  const matches = rows.filter((row) => row.failure.includes(quote.text));
  if (matches.length !== 1) return `quotes text that ${matches.length} rows of section 5.4.2 contain: "${quote.text}"`;
  const [row] = matches;
  const columns: Column[] = FROZEN_COLUMN_ONLY.has(code) ? ['frozen'] : DRAFT_COLUMN_ONLY.has(code) ? ['draft'] : ['draft', 'frozen'];
  compared.set(row, new Set([...(compared.get(row) ?? []), ...columns]));

  if (columns.length === 1 && frozenDisposition !== undefined) return 'has a frozenDisposition, but is compared with one column only';
  for (const column of columns) {
    const value = column === 'frozen' ? frozenDisposition ?? disposition : disposition;
    if (value !== row[column]) return `is ${value} in the ${column} column, and its row says ${row[column]}`;
  }
  return null;
}

function problemsOf(rows: Row[], codes: Codes): string[] {
  const compared = new Map<Row, Set<Column>>();
  const problems = Object.entries(codes).flatMap(([code, entry]) => {
    const problem = problemOf(code, entry, rows, compared);
    return problem === null ? [] : [`${code} ${problem}`];
  });
  for (const code of [...FROZEN_COLUMN_ONLY, ...DRAFT_COLUMN_ONLY, ...NOT_IN_TABLE, ...NO_DISPOSITION]) {
    if (codes[code] === undefined) problems.push(`${code} is listed in this gate and is not a registered code`);
  }
  for (const row of rows) {
    const columns = compared.get(row);
    const listed = ROWS_WITHOUT_CODE.find(([start]) => row.failure.startsWith(plain(start)));
    const wrongRow = (problem: string): number => problems.push(`the row "${row.failure.slice(0, 80)}" ${problem}`);
    if (listed !== undefined) {
      if (columns !== undefined) wrongRow('is listed as one without a code, and a code quotes it');
      if (row.draft !== listed[1] || row.frozen !== listed[2]) wrongRow(`gives ${row.draft} and ${row.frozen}, not ${listed[1]} and ${listed[2]}`);
    } else if (columns === undefined) {
      wrongRow('is quoted by no code');
    } else {
      for (const column of ['draft', 'frozen'] as const) {
        if (row[column] !== null && !columns.has(column)) wrongRow(`gives ${row[column]} in its ${column} column, which no code has`);
      }
    }
  }
  for (const [start] of ROWS_WITHOUT_CODE) {
    if (!rows.some((row) => row.failure.startsWith(plain(start)))) problems.push(`no row of section 5.4.2 begins "${start}"`);
  }
  return problems;
}

/** Changes to a vocabulary and a table that agree, each of which this gate has to refuse. */
function* wrong(rows: Row[], codes: Codes): Generator<[string, Row[], Codes]> {
  const others = (value: unknown): (Disposition | null)[] => [null, ...DISPOSITIONS].filter((d) => d !== value);
  const quoting = (row: Row): string => `State Machine section 5.4.2 (${row.failure})`;
  for (const [code, entry] of Object.entries(codes)) {
    const changed = (what: string, fields: Partial<ErrorCodeEntry>): [string, Row[], Codes] =>
      [`${code} ${what}`, rows, { ...codes, [code]: { ...entry, ...fields } as ErrorCodeEntry }];
    const inTable = isDisposition(entry.disposition) && !NOT_IN_TABLE.has(code);
    for (const disposition of others(entry.disposition)) if (disposition === null || inTable) yield changed(`as ${disposition}`, { disposition });
    for (const frozenDisposition of [undefined, 'FATAL', ...DISPOSITIONS].filter((d) => d !== entry.frozenDisposition)) {
      yield changed(`as ${frozenDisposition} when frozen`, { frozenDisposition } as Partial<ErrorCodeEntry>);
    }
    if (inTable) {
      yield changed('without a quoted row', { dispositionClause: 'State Machine section 5.4' });
      const { text } = quotedRow(entry.dispositionClause ?? '') ?? { text: '' };
      for (const stated of others(entry.disposition)) {
        if (stated !== null) yield changed(`with a clause that says ${stated}`, { dispositionClause: `State Machine section 5.4.2 (${text} — ${stated} in every state)` });
      }
    }
    if (NOT_IN_TABLE.has(code)) yield changed('with a quoted row', { dispositionClause: quoting(rows[0]) });
    if (entry.disposition === null) yield changed('with a disposition', { disposition: rows[0].draft, dispositionClause: quoting(rows[0]) });
  }
  for (const code of [...FROZEN_COLUMN_ONLY, ...DRAFT_COLUMN_ONLY, ...NOT_IN_TABLE, ...NO_DISPOSITION]) {
    yield [`a vocabulary without ${code}`, rows, Object.fromEntries(Object.entries(codes).filter(([other]) => other !== code))];
  }
  for (const row of rows) {
    const without = rows.filter((other) => other !== row);
    yield [`a table without the row "${row.failure}"`, without, codes];
    for (const column of ['draft', 'frozen'] as const) {
      for (const value of others(row[column])) {
        yield [`${value} in the ${column} column of "${row.failure}"`, rows.map((other) => (other === row ? { ...row, [column]: value } : other)), codes];
      }
    }
    if (ROWS_WITHOUT_CODE.some(([start]) => row.failure.startsWith(plain(start)))) {
      yield [`a code that quotes "${row.failure}"`, rows, { ...codes, 'CDX-E-OTHER': { summary: '', clause: '', disposition: row.draft, dispositionClause: quoting(row) } as ErrorCodeEntry }];
    }
  }
  yield ['a row that no code quotes', [...rows, { failure: 'another failure', draft: 'WARNING', frozen: 'WARNING' }], codes];
  yield ['a row that occurs twice', [...rows, rows[0]], codes];
}

const rows = table(fs.readFileSync(STATE_MACHINE, 'utf8'));
const { codes } = errorVocabulary();
const problems = problemsOf(rows, codes);
if (problems.length === 0) {
  for (const [what, otherRows, otherCodes] of wrong(rows, codes)) {
    if (problemsOf(otherRows, otherCodes).length === 0) problems.push(`self-test: this gate accepts ${what}`);
  }
  for (const cells of ['WARNING', 'WARNING | WARNING, or REJECT in a published document', '**REJECT** | REJECT', '— | reported as a WARNING']) {
    let refused = false;
    try {
      table(`| Failure class | DRAFT / REVIEW | FROZEN / PUBLISHED |\n|---|---|---|\n| a failure | ${cells} |\n`);
    } catch {
      refused = true;
    }
    if (!refused) problems.push(`self-test: this gate accepts a row with the cells "${cells}"`);
  }
}

if (problems.length > 0) {
  for (const problem of problems) console.error(`  ✗ ${problem}`);
  console.error(`\n${problems.length} disposition(s) do not agree with State Machine section 5.4.2`);
  process.exit(1);
}
const compared = Object.keys(codes).length - NOT_IN_TABLE.size - NO_DISPOSITION.size;
console.log(`✓ the dispositions of ${compared} codes agree with the table in State Machine section 5.4.2, which has ${rows.length} rows`);
