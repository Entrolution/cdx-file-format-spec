const REFUSED = /[/#%\p{White_Space}\p{Cc}\p{Default_Ignorable_Code_Point}]/u;

/**
 * Whether a string is one identifier (Anchors and References section 2.1). A pattern that matches
 * the whole of a very long id overflows the stack, so this looks for one refused character.
 */
export function isAnchorId(value: string): boolean {
  return value !== '' && !REFUSED.test(value);
}
