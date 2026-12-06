// Escape display controls without changing retained evidence or ordinary Unicode text.
export function safeTerminal(value) {
  return String(value).replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/gu,
    character => `\\u${character.codePointAt(0).toString(16).padStart(4, '0')}`);
}
export const print = value => console.log(safeTerminal(value));

export function blueRunSummary(value, color = process.stdout.isTTY === true && process.env.NO_COLOR === undefined && process.env.TERM !== 'dumb') {
  const message = safeTerminal(value);
  return color ? `\x1b[34m${message}\x1b[0m` : message;
}
