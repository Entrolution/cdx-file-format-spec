/**
 * Certification paths to a verifier's trust store (Security Extension section 3.9).
 */

import { structureVerifies, type Certificate } from './x509.js';

/** A path starts at the certificate in question and ends at its anchor, both included. */
export type Path = readonly Certificate[];

export type PathResult = { chainResult: 'anchored'; paths: Path[] } | { chainResult: 'untrusted' | 'unknown' };

/** How many steps the search takes before this reader gives up. */
const SEARCH_LIMIT = 200;

/** Whether `issuer` issued `certificate` and may do so, or undefined where this reader cannot tell. */
const issued = (issuer: Certificate, certificate: Certificate): boolean | undefined =>
  issuer.authority ? structureVerifies(certificate.signed, issuer.publicKey) : false;

/** Whether a path that ends at an anchor passes the path check, or undefined where this reader cannot tell. */
function passes(path: Path): boolean | undefined {
  let authorities = 0;
  for (const issuer of path.slice(1)) {
    if (issuer.pathLength < authorities) return false;
    if (issuer.issuer !== issuer.subject) authorities++;
  }
  const checks = [
    ...path.slice(0, -1).map((certificate) => certificate.processed),
    ...path.slice(1).map((issuer, i) => issued(issuer, path[i])),
    ...path.slice(1).map((issuer) => !issuer.limitsNames || undefined),
  ];
  if (checks.includes(false)) return false;
  return checks.includes(undefined) ? undefined : true;
}

/** Finds the valid paths of `certificate`, or none of them where the search takes too long. `offered` has the other certificates at hand, in any order. */
export function findPaths(certificate: Certificate, store: readonly Certificate[], offered: readonly Certificate[]): PathResult {
  const anchors = new Set(store.map((anchor) => anchor.id));
  const pool = [...new Map([...store, ...offered].map((c) => [c.id, c])).values()];
  const paths: Path[] = [];
  let failed = false;
  let steps = 0;

  const extend = (path: Path): void => {
    if (++steps > SEARCH_LIMIT) return;
    const last = path[path.length - 1];
    if (anchors.has(last.id)) {
      const result = passes(path);
      if (result === true) paths.push(path);
      if (result === false) failed = true;
      return;
    }
    if (last.issuer === last.subject) failed = true;
    for (const issuer of pool) {
      if (issuer.subject === last.issuer && !path.some((c) => c.id === issuer.id)) extend([...path, issuer]);
    }
  };

  extend([certificate]);
  if (steps > SEARCH_LIMIT) return { chainResult: 'unknown' };
  return paths.length > 0 ? { chainResult: 'anchored', paths } : { chainResult: failed ? 'untrusted' : 'unknown' };
}
