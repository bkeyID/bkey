// copyright © 2026 bkey inc. all rights reserved.

/**
 * Reads one attached file out of a PDF, and nothing else.
 *
 * This is not a PDF library. It follows the file's cross-reference data from
 * the end of the file to the catalog, walks the tree of attached files, and
 * decodes the one stream asked for. It draws nothing, runs nothing, and never
 * touches the pages.
 *
 * The file is treated as hostile. Every loop is bounded: the number of
 * cross-reference sections and entries, the objects looked up, the values
 * parsed, the nesting depth, and the bytes inflated. A file that goes past a
 * bound is reported as such, not parsed further. A damaged cross-reference
 * table is an error, never "repaired" by scanning the file for objects: two
 * readers that repair differently would see two different documents.
 *
 * For the same reason this reader is stricter than the PDF readers people
 * use, and never guesses. Where a file can be read two ways it is refused:
 * a dictionary with one key twice, one object number listed twice in a
 * cross-reference section, a `stream` keyword without the line end the
 * format requires, a stream whose /Length does not end at `endstream`, a
 * file with both a cross-reference table and a stream for the same revision
 * (/XRefStm), two attachments that could each be the one asked for.
 */

const MAX_XREF_SECTIONS = 64;
const MAX_XREF_ENTRIES = 2_000_000;
const MAX_LOOKUPS = 5_000;
const MAX_WORK = 4_000_000;
const MAX_NESTING = 32;
const MAX_COLLECTION = 65_536;
const MAX_TREE_NODES = 2_000;
const MAX_INFLATED_TOTAL = 64 * 1024 * 1024;
const MAX_OBJECT_STREAM = 16 * 1024 * 1024;
const MAX_PREDICTOR_COLUMNS = 64;

export type PdfFailure = 'malformed' | 'unsupported' | 'limit' | 'ambiguous';

export type AttachmentRead =
  | { ok: true; bytes: Uint8Array | null }
  | { ok: false; kind: PdfFailure; detail: string };

class PdfError extends Error {
  constructor(
    readonly kind: PdfFailure,
    detail: string,
  ) {
    super(detail);
  }
}

const malformed = (detail: string) => new PdfError('malformed', detail);

class PdfName {
  constructor(readonly name: string) {}
}
class PdfString {
  constructor(readonly bytes: Uint8Array) {}
}
class PdfRef {
  constructor(readonly num: number) {}
}
class PdfDict {
  constructor(readonly map: Map<string, PdfValue>) {}
  get(key: string): PdfValue | undefined {
    return this.map.get(key);
  }
}
class PdfStream {
  constructor(
    readonly dict: PdfDict,
    readonly start: number,
  ) {}
}
type PdfValue = null | boolean | number | PdfName | PdfString | PdfRef | PdfValue[] | PdfDict;

const isSpace = (c: number | undefined) =>
  c === 0 || c === 9 || c === 10 || c === 12 || c === 13 || c === 32;
const isDelimiter = (c: number | undefined) =>
  c === 0x28 || c === 0x29 || c === 0x3c || c === 0x3e || c === 0x5b || c === 0x5d ||
  c === 0x7b || c === 0x7d || c === 0x2f || c === 0x25; // ( ) < > [ ] { } / %
const hexValue = (c: number | undefined): number => {
  if (c === undefined) return -1;
  if (c >= 0x30 && c <= 0x39) return c - 0x30;
  if (c >= 0x41 && c <= 0x46) return c - 0x37;
  if (c >= 0x61 && c <= 0x66) return c - 0x57;
  return -1;
};

/** Counts the work done on one file, across every parse of it. */
interface Budget {
  work: number;
}

function spend(budget: Budget, amount: number): void {
  budget.work += amount;
  if (budget.work > MAX_WORK) throw new PdfError('limit', 'the PDF takes too much work to read');
}

class Lexer {
  constructor(
    readonly buf: Uint8Array,
    public pos: number,
    private readonly budget: Budget,
  ) {}

  skipSpace(): void {
    const start = this.pos;
    for (;;) {
      const c = this.buf[this.pos];
      if (isSpace(c)) this.pos += 1;
      else if (c === 0x25) {
        while (this.pos < this.buf.length && this.buf[this.pos] !== 10 && this.buf[this.pos] !== 13)
          this.pos += 1;
      } else break;
    }
    spend(this.budget, (this.pos - start) >> 6);
  }

  startsWith(word: string): boolean {
    for (let i = 0; i < word.length; i += 1) {
      if (this.buf[this.pos + i] !== word.charCodeAt(i)) return false;
    }
    return true;
  }

  /** Consume a keyword that must be next, followed by a space or delimiter. */
  keyword(word: string): void {
    this.skipSpace();
    const end = this.buf[this.pos + word.length];
    if (!this.startsWith(word) || !(end === undefined || isSpace(end) || isDelimiter(end))) {
      throw malformed(`expected "${word}" at byte ${this.pos}`);
    }
    this.pos += word.length;
  }

  /** An unsigned integer token. */
  integer(): number {
    this.skipSpace();
    const start = this.pos;
    let value = 0;
    for (;;) {
      const c = this.buf[this.pos];
      if (c === undefined || c < 0x30 || c > 0x39) break;
      value = value * 10 + (c - 0x30);
      this.pos += 1;
      if (this.pos - start > 15) throw malformed('an integer is too long');
    }
    if (this.pos === start) throw malformed(`expected an integer at byte ${start}`);
    return value;
  }

  value(depth = 0): PdfValue {
    if (depth > MAX_NESTING) throw new PdfError('limit', 'the PDF nests objects too deeply');
    spend(this.budget, 1);
    this.skipSpace();
    const c = this.buf[this.pos];
    if (c === undefined) throw malformed('the PDF ends inside an object');
    if (c === 0x2f) return this.name();
    if (c === 0x28) return this.literalString();
    if (c === 0x3c) return this.buf[this.pos + 1] === 0x3c ? this.dict(depth) : this.hexString();
    if (c === 0x5b) return this.array(depth);
    if ((c >= 0x30 && c <= 0x39) || c === 0x2b || c === 0x2d || c === 0x2e) return this.number();
    for (const [word, value] of [['true', true], ['false', false], ['null', null]] as const) {
      // "nullstream" or "truex" is not the keyword followed by something.
      const end = this.buf[this.pos + word.length];
      if (this.startsWith(word) && (end === undefined || isSpace(end) || isDelimiter(end))) {
        this.pos += word.length;
        return value;
      }
    }
    throw malformed(`unexpected byte at ${this.pos}`);
  }

  private name(): PdfName {
    this.pos += 1;
    let out = '';
    for (;;) {
      const c = this.buf[this.pos];
      if (c === undefined || isSpace(c) || isDelimiter(c)) break;
      if (c === 0x23) {
        const hi = hexValue(this.buf[this.pos + 1]);
        const lo = hexValue(this.buf[this.pos + 2]);
        if (hi < 0 || lo < 0) throw malformed('a name has a bad # escape');
        out += String.fromCharCode(hi * 16 + lo);
        this.pos += 3;
      } else {
        out += String.fromCharCode(c);
        this.pos += 1;
      }
      if (out.length > 1024) throw malformed('a name is too long');
    }
    return new PdfName(out);
  }

  private literalString(): PdfString {
    const start = this.pos;
    this.pos += 1;
    const out: number[] = [];
    let open = 1;
    for (;;) {
      const c = this.buf[this.pos];
      if (c === undefined) throw malformed('the PDF ends inside a string');
      this.pos += 1;
      if (c === 0x5c) {
        const e = this.buf[this.pos];
        this.pos += 1;
        if (e === 0x6e) out.push(10);
        else if (e === 0x72) out.push(13);
        else if (e === 0x74) out.push(9);
        else if (e === 0x62) out.push(8);
        else if (e === 0x66) out.push(12);
        else if (e !== undefined && e >= 0x30 && e <= 0x37) {
          let code = e - 0x30;
          for (let i = 0; i < 2; i += 1) {
            const d = this.buf[this.pos];
            if (d === undefined || d < 0x30 || d > 0x37) break;
            code = code * 8 + (d - 0x30);
            this.pos += 1;
          }
          out.push(code & 0xff);
        } else if (e === 13) {
          if (this.buf[this.pos] === 10) this.pos += 1;
        } else if (e !== 10 && e !== undefined) out.push(e);
      } else if (c === 0x28) {
        open += 1;
        out.push(c);
      } else if (c === 0x29) {
        open -= 1;
        if (open === 0) break;
        out.push(c);
      } else out.push(c);
      if (out.length > MAX_COLLECTION) throw new PdfError('limit', 'a string is too long');
    }
    spend(this.budget, (this.pos - start) >> 6);
    return new PdfString(Uint8Array.from(out));
  }

  private hexString(): PdfString {
    this.pos += 1;
    const out: number[] = [];
    let high = -1;
    for (;;) {
      const c = this.buf[this.pos];
      if (c === undefined) throw malformed('the PDF ends inside a string');
      this.pos += 1;
      if (c === 0x3e) break;
      if (isSpace(c)) continue;
      const v = hexValue(c);
      if (v < 0) throw malformed('a hex string has a character that is not hex');
      if (high < 0) high = v;
      else {
        out.push(high * 16 + v);
        high = -1;
      }
      if (out.length > MAX_COLLECTION) throw new PdfError('limit', 'a string is too long');
    }
    if (high >= 0) out.push(high * 16);
    spend(this.budget, out.length >> 5);
    return new PdfString(Uint8Array.from(out));
  }

  private dict(depth: number): PdfDict {
    this.pos += 2;
    const map = new Map<string, PdfValue>();
    for (;;) {
      this.skipSpace();
      if (this.buf[this.pos] === 0x3e && this.buf[this.pos + 1] === 0x3e) {
        this.pos += 2;
        return new PdfDict(map);
      }
      if (this.buf[this.pos] !== 0x2f) throw malformed(`a dictionary key is not a name at ${this.pos}`);
      const key = this.name().name;
      const value = this.value(depth + 1);
      // Readers differ in which of two members with one key they keep, so a
      // file that has them can show two readers two different proofs.
      if (map.has(key)) throw malformed(`a dictionary has two /${key} members`);
      map.set(key, value);
      if (map.size > 4096) throw new PdfError('limit', 'a dictionary has too many members');
    }
  }

  private array(depth: number): PdfValue[] {
    this.pos += 1;
    const out: PdfValue[] = [];
    for (;;) {
      this.skipSpace();
      if (this.buf[this.pos] === 0x5d) {
        this.pos += 1;
        return out;
      }
      out.push(this.value(depth + 1));
      if (out.length > MAX_COLLECTION) throw new PdfError('limit', 'an array is too long');
    }
  }

  private number(): number | PdfRef {
    const start = this.pos;
    let c = this.buf[this.pos];
    if (c === 0x2b || c === 0x2d) this.pos += 1;
    let digits = 0;
    let dots = 0;
    for (;;) {
      c = this.buf[this.pos];
      if (c !== undefined && c >= 0x30 && c <= 0x39) digits += 1;
      else if (c === 0x2e) dots += 1;
      else break;
      this.pos += 1;
      if (this.pos - start > 40) throw malformed('a number is too long');
    }
    if (digits === 0 || dots > 1) throw malformed(`a number is malformed at ${start}`);
    let text = '';
    for (let i = start; i < this.pos; i += 1) text += String.fromCharCode(this.buf[i]!);
    const value = Number(text);
    if (!Number.isFinite(value)) throw malformed('a number is malformed');
    if (dots === 0 && value >= 0) {
      // "12 0 R" is a reference to object 12; anything else is the number.
      const after = this.pos;
      try {
        this.integer();
        this.skipSpace();
        const next = this.buf[this.pos + 1];
        if (this.buf[this.pos] === 0x52 && (next === undefined || isSpace(next) || isDelimiter(next))) {
          this.pos += 1;
          return new PdfRef(value);
        }
      } catch (err) {
        if (err instanceof PdfError && err.kind === 'limit') throw err;
      }
      this.pos = after;
    }
    return value;
  }
}

type XrefEntry =
  | { kind: 'free' }
  | { kind: 'offset'; offset: number }
  | { kind: 'packed'; stream: number; index: number };

interface ObjectStream {
  data: Uint8Array;
  first: number;
  numbers: number[];
  offsets: number[];
}

/** Inflate zlib data, refusing to produce more than `limit` bytes. */
async function inflate(data: Uint8Array, limit: number): Promise<Uint8Array> {
  if (typeof DecompressionStream !== 'function') {
    throw new PdfError('unsupported', 'this runtime has no DecompressionStream');
  }
  const stream = new DecompressionStream('deflate');
  const writer = stream.writable.getWriter();
  // Errors surface on the read side; the write side must not reject unheard.
  void writer.write(data.slice()).catch(() => {});
  void writer.close().catch(() => {});
  const reader = stream.readable.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > limit) {
        void reader.cancel().catch(() => {});
        throw new PdfError('limit', 'a compressed stream is too large when inflated');
      }
      chunks.push(value);
    }
  } catch (err) {
    if (err instanceof PdfError) throw err;
    throw malformed('a compressed stream is damaged');
  }
  const out = new Uint8Array(total);
  let at = 0;
  for (const chunk of chunks) {
    out.set(chunk, at);
    at += chunk.length;
  }
  return out;
}

/** Undo a PNG predictor (PDF /Predictor 10 to 15) over rows of `columns` bytes. */
function unpredict(data: Uint8Array, columns: number): Uint8Array {
  if (!Number.isInteger(columns) || columns < 1) throw malformed('a predicted stream has a bad /Columns');
  // Wide rows are a valid PDF this reader does not undo, not a damaged one.
  if (columns > MAX_PREDICTOR_COLUMNS) {
    throw new PdfError('unsupported', 'a stream uses a predictor with rows this reader does not undo');
  }
  const row = columns + 1;
  if (data.length % row !== 0) throw malformed('a predicted stream has the wrong size');
  const out = new Uint8Array((data.length / row) * columns);
  for (let r = 0; r * row < data.length; r += 1) {
    const filter = data[r * row]!;
    for (let i = 0; i < columns; i += 1) {
      const raw = data[r * row + 1 + i]!;
      const left = i > 0 ? out[r * columns + i - 1]! : 0;
      const up = r > 0 ? out[(r - 1) * columns + i]! : 0;
      const upLeft = r > 0 && i > 0 ? out[(r - 1) * columns + i - 1]! : 0;
      let predicted = 0;
      if (filter === 1) predicted = left;
      else if (filter === 2) predicted = up;
      else if (filter === 3) predicted = (left + up) >> 1;
      else if (filter === 4) {
        const p = left + up - upLeft;
        const pa = Math.abs(p - left);
        const pb = Math.abs(p - up);
        const pc = Math.abs(p - upLeft);
        predicted = pa <= pb && pa <= pc ? left : pb <= pc ? up : upLeft;
      } else if (filter !== 0) throw malformed('a predicted stream has an unknown row filter');
      out[r * columns + i] = (raw + predicted) & 0xff;
    }
  }
  return out;
}

class PdfFile {
  private readonly xref = new Map<number, XrefEntry>();
  private readonly cache = new Map<number, PdfValue | PdfStream>();
  private readonly objectStreams = new Map<number, ObjectStream>();
  private readonly budget: Budget = { work: 0 };
  private entries = 0;
  private lookups = 0;
  private inflated = 0;
  trailer: PdfDict | undefined;

  constructor(private readonly buf: Uint8Array) {}

  private lexer(pos: number, buf = this.buf): Lexer {
    if (!Number.isInteger(pos) || pos < 0 || pos >= buf.length) {
      throw malformed('an offset points outside the file');
    }
    return new Lexer(buf, pos, this.budget);
  }

  /** `inSection` holds the object numbers the section being read has listed so far. */
  private setEntry(num: number, entry: XrefEntry, inSection: Set<number>): void {
    this.entries += 1;
    if (this.entries > MAX_XREF_ENTRIES) {
      throw new PdfError('limit', 'the PDF has too many cross-reference entries');
    }
    // One section listing a number twice: readers differ in which they keep.
    if (inSection.has(num)) {
      throw malformed(`a cross-reference section lists object ${num} twice`);
    }
    inSection.add(num);
    // Sections are read newest first: the first entry seen for a number wins.
    if (!this.xref.has(num)) this.xref.set(num, entry);
  }

  async load(): Promise<void> {
    const tail = this.buf.subarray(Math.max(0, this.buf.length - 2048));
    let at = -1;
    const word = 'startxref';
    for (let i = tail.length - word.length; i >= 0; i -= 1) {
      let hit = true;
      for (let j = 0; j < word.length && hit; j += 1) hit = tail[i + j] === word.charCodeAt(j);
      if (hit) {
        at = this.buf.length - tail.length + i;
        break;
      }
    }
    if (at < 0) throw malformed('the PDF has no startxref: it is cut short or not a PDF');
    let next: number | undefined = this.lexer(at + word.length).integer();
    const seen = new Set<number>();
    while (next !== undefined) {
      if (seen.has(next)) throw malformed('the cross-reference sections form a loop');
      seen.add(next);
      if (seen.size > MAX_XREF_SECTIONS) {
        throw new PdfError('limit', 'the PDF has too many cross-reference sections');
      }
      const dict = await this.section(next);
      this.trailer ??= dict;
      // A table with a cross-reference stream beside it (a "hybrid" file)
      // shows old and new readers different objects by design, and new
      // readers differ in how they combine the two.
      if (dict.get('XRefStm') !== undefined) {
        throw new PdfError('unsupported', 'the PDF has a cross-reference table and a stream for one revision (/XRefStm)');
      }
      const prev = dict.get('Prev');
      next = typeof prev === 'number' ? prev : undefined;
    }
  }

  /** Read one cross-reference section, a table or a stream; return its dictionary. */
  private async section(offset: number): Promise<PdfDict> {
    const lex = this.lexer(offset);
    lex.skipSpace();
    if (!lex.startsWith('xref')) return this.xrefStream(lex);
    lex.keyword('xref');
    const listed = new Set<number>();
    for (;;) {
      lex.skipSpace();
      if (lex.startsWith('trailer')) break;
      const first = lex.integer();
      const count = lex.integer();
      for (let i = 0; i < count; i += 1) {
        const entryOffset = lex.integer();
        lex.integer();
        lex.skipSpace();
        const flag = this.buf[lex.pos];
        lex.pos += 1;
        if (flag === 0x6e) this.setEntry(first + i, { kind: 'offset', offset: entryOffset }, listed);
        else if (flag === 0x66) this.setEntry(first + i, { kind: 'free' }, listed);
        else throw malformed('a cross-reference entry is neither in use nor free');
      }
    }
    lex.keyword('trailer');
    const dict = lex.value();
    if (!(dict instanceof PdfDict)) throw malformed('the trailer is not a dictionary');
    return dict;
  }

  private async xrefStream(lex: Lexer): Promise<PdfDict> {
    const object = this.indirect(lex);
    if (!(object instanceof PdfStream)) throw malformed('startxref points at no cross-reference data');
    const { dict } = object;
    const type = dict.get('Type');
    if (!(type instanceof PdfName) || type.name !== 'XRef') {
      throw malformed('startxref points at no cross-reference data');
    }
    const data = await this.decode(object, MAX_OBJECT_STREAM);
    const widths = dict.get('W');
    const size = dict.get('Size');
    if (!Array.isArray(widths) || widths.length !== 3 || typeof size !== 'number') {
      throw malformed('a cross-reference stream has no /W or /Size');
    }
    const [w0, w1, w2] = widths.map((w) => {
      if (typeof w !== 'number' || !Number.isInteger(w) || w < 0 || w > 6) {
        throw malformed('a cross-reference stream has a bad /W');
      }
      return w;
    }) as [number, number, number];
    const index = dict.get('Index') ?? [0, size];
    if (!Array.isArray(index) || index.length % 2 !== 0) {
      throw malformed('a cross-reference stream has a bad /Index');
    }
    const width = w0 + w1 + w2;
    const listed = new Set<number>();
    let at = 0;
    const field = (bytes: number, fallback: number) => {
      if (bytes === 0) return fallback;
      let value = 0;
      for (let i = 0; i < bytes; i += 1) value = value * 256 + data[at + i]!;
      at += bytes;
      return value;
    };
    for (let i = 0; i < index.length; i += 2) {
      const first = index[i];
      const count = index[i + 1];
      if (typeof first !== 'number' || typeof count !== 'number' || first < 0 || count < 0) {
        throw malformed('a cross-reference stream has a bad /Index');
      }
      if (at + count * width > data.length) throw malformed('a cross-reference stream is cut short');
      for (let n = 0; n < count; n += 1) {
        const kind = field(w0, 1);
        const second = field(w1, 0);
        const third = field(w2, 0);
        if (kind === 0) this.setEntry(first + n, { kind: 'free' }, listed);
        else if (kind === 1) this.setEntry(first + n, { kind: 'offset', offset: second }, listed);
        else if (kind === 2) this.setEntry(first + n, { kind: 'packed', stream: second, index: third }, listed);
        // Any other kind is reserved: the object reads as null.
        else this.setEntry(first + n, { kind: 'free' }, listed);
      }
    }
    return dict;
  }

  /** Parse "N G obj ..." at the lexer; a dictionary followed by a stream gives a stream. */
  private indirect(lex: Lexer, expected?: number): PdfValue | PdfStream {
    const num = lex.integer();
    lex.integer();
    lex.keyword('obj');
    if (expected !== undefined && num !== expected) {
      throw malformed(`the cross-reference entry for object ${expected} points at object ${num}`);
    }
    const value = lex.value();
    if (!(value instanceof PdfDict)) return value;
    lex.skipSpace();
    if (!lex.startsWith('stream')) return value;
    lex.pos += 6;
    // The format requires CR LF or LF here, and says a lone CR is not one.
    // A reader that takes anything else starts the data a byte off from a
    // reader that does not, or sees a stream where the other sees none.
    if (lex.buf[lex.pos] === 13 && lex.buf[lex.pos + 1] === 10) lex.pos += 2;
    else if (lex.buf[lex.pos] === 10) lex.pos += 1;
    else throw malformed(`"stream" at byte ${lex.pos - 6} is not followed by a line end`);
    return new PdfStream(value, lex.pos);
  }

  /** The object a reference names, or the value itself. Null when there is none. */
  async resolve(value: PdfValue | undefined): Promise<PdfValue | PdfStream> {
    let current: PdfValue | PdfStream = value ?? null;
    for (let hops = 0; current instanceof PdfRef; hops += 1) {
      if (hops > 8) throw malformed('references point at each other');
      current = await this.object(current.num);
    }
    return current;
  }

  private async object(num: number): Promise<PdfValue | PdfStream> {
    const cached = this.cache.get(num);
    if (cached !== undefined) return cached;
    this.lookups += 1;
    if (this.lookups > MAX_LOOKUPS) throw new PdfError('limit', 'the PDF needs too many lookups');
    const entry = this.xref.get(num);
    let value: PdfValue | PdfStream = null;
    if (entry?.kind === 'offset') value = this.indirect(this.lexer(entry.offset), num);
    else if (entry?.kind === 'packed') value = await this.packed(num, entry.stream, entry.index);
    this.cache.set(num, value);
    return value;
  }

  private async packed(num: number, streamNum: number, index: number): Promise<PdfValue> {
    let stream = this.objectStreams.get(streamNum);
    if (!stream) {
      const entry = this.xref.get(streamNum);
      // An object stream is never itself inside an object stream.
      if (entry?.kind !== 'offset') throw malformed('an object stream is missing');
      const object = this.indirect(this.lexer(entry.offset), streamNum);
      if (!(object instanceof PdfStream)) throw malformed('an object stream is not a stream');
      const count = object.dict.get('N');
      const first = object.dict.get('First');
      if (typeof count !== 'number' || typeof first !== 'number' || count < 0 || count > MAX_COLLECTION) {
        throw malformed('an object stream has no /N or /First');
      }
      const data = await this.decode(object, MAX_OBJECT_STREAM);
      const head = data.length > 0 ? this.lexer(0, data) : undefined;
      const numbers: number[] = [];
      const offsets: number[] = [];
      for (let i = 0; i < count; i += 1) {
        if (!head) throw malformed('an object stream is empty');
        numbers.push(head.integer());
        offsets.push(head.integer());
      }
      stream = { data, first, numbers, offsets };
      this.objectStreams.set(streamNum, stream);
    }
    if (stream.numbers[index] !== num) {
      throw malformed(`object ${num} is not where the cross-reference data says`);
    }
    return this.lexer(stream.first + stream.offsets[index]!, stream.data).value();
  }

  /** A stream's bytes with its filter undone: none, or one FlateDecode. */
  async decode(stream: PdfStream, limit: number): Promise<Uint8Array> {
    const length = await this.resolve(stream.dict.get('Length'));
    if (typeof length !== 'number' || !Number.isInteger(length) || length < 0) {
      throw malformed('a stream has no /Length');
    }
    if (stream.start + length > this.buf.length) throw malformed('a stream runs past the end of the file');
    const raw = this.buf.subarray(stream.start, stream.start + length);
    // A reader that goes by /Length and one that looks for "endstream" must
    // find the same bytes: the keyword follows the data, after at most one
    // line end.
    let end = stream.start + length;
    if (this.buf[end] === 13 && this.buf[end + 1] === 10) end += 2;
    else if (this.buf[end] === 13 || this.buf[end] === 10) end += 1;
    const word = 'endstream';
    for (let i = 0; i < word.length; i += 1) {
      if (this.buf[end + i] !== word.charCodeAt(i)) {
        throw malformed('a stream does not end where its /Length says');
      }
    }
    let filter = await this.resolve(stream.dict.get('Filter'));
    let parms = await this.resolve(stream.dict.get('DecodeParms'));
    if (Array.isArray(filter)) {
      if (filter.length > 1) throw new PdfError('unsupported', 'a stream uses more than one filter');
      filter = await this.resolve(filter[0]);
      parms = Array.isArray(parms) ? await this.resolve(parms[0]) : parms;
    }
    if (filter === null) {
      if (raw.length > limit) throw new PdfError('limit', 'a stream is too large');
      return raw;
    }
    if (!(filter instanceof PdfName) || filter.name !== 'FlateDecode') {
      throw new PdfError('unsupported', 'a stream uses a filter other than FlateDecode');
    }
    const room = Math.min(limit, MAX_INFLATED_TOTAL - this.inflated);
    const data = await inflate(raw, room);
    this.inflated += data.length;
    if (!(parms instanceof PdfDict)) return data;
    const predictor = parms.get('Predictor') ?? 1;
    if (predictor === 1) return data;
    const colors = parms.get('Colors') ?? 1;
    const bits = parms.get('BitsPerComponent') ?? 8;
    const columns = parms.get('Columns') ?? 1;
    if (typeof predictor !== 'number' || predictor < 10 || colors !== 1 || bits !== 8 || typeof columns !== 'number') {
      throw new PdfError('unsupported', 'a stream uses a predictor this reader does not undo');
    }
    return unpredict(data, columns);
  }
}

/** Text of a PDF string: UTF-16BE or UTF-8 when marked so, else one byte per character. */
function pdfText(value: PdfValue | PdfStream | undefined): string | null {
  if (!(value instanceof PdfString)) return null;
  const b = value.bytes;
  try {
    if (b[0] === 0xfe && b[1] === 0xff) return new TextDecoder('utf-16be', { fatal: true }).decode(b.subarray(2));
    if (b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) return new TextDecoder('utf-8', { fatal: true }).decode(b.subarray(3));
  } catch {
    return null;
  }
  let out = '';
  for (const byte of b) out += String.fromCharCode(byte);
  return out;
}

/**
 * Read the file attached to a PDF under `name`.
 *
 * `bytes: null` is a PDF that was read and has no such attachment. More than
 * one attachment that could be the one asked for is `ambiguous`: readers
 * differ in which they would pick, so neither is picked here. A file is
 * matched by its key in the tree of attached files, and by the file name in
 * its own entry, because readers differ in that too.
 *
 * Never throws for anything in the file.
 */
export async function readAttachment(
  pdf: Uint8Array,
  name: string,
  maxBytes: number,
): Promise<AttachmentRead> {
  try {
    const file = new PdfFile(pdf);
    await file.load();
    const trailer = file.trailer;
    if (!trailer) throw malformed('the PDF has no trailer');
    if (trailer.get('Encrypt') !== undefined && trailer.get('Encrypt') !== null) {
      throw new PdfError('unsupported', 'the PDF is encrypted');
    }
    const root = await file.resolve(trailer.get('Root'));
    if (!(root instanceof PdfDict)) throw malformed('the PDF has no catalog');
    const names = await file.resolve(root.get('Names'));
    const tree = names instanceof PdfDict ? await file.resolve(names.get('EmbeddedFiles')) : null;
    if (!(tree instanceof PdfDict)) return { ok: true, bytes: null };

    // A set: one attachment listed twice, or matched by its key and by its
    // own name, is still one attachment. Two different ones are ambiguous.
    const found = new Set<PdfDict>();
    const pending: { node: PdfDict; depth: number }[] = [{ node: tree, depth: 0 }];
    let visited = 0;
    while (pending.length > 0) {
      const { node, depth } = pending.pop()!;
      visited += 1;
      if (visited > MAX_TREE_NODES || depth > MAX_NESTING) {
        throw new PdfError('limit', 'the PDF has too many attached files to search');
      }
      const pairs = await file.resolve(node.get('Names'));
      if (Array.isArray(pairs)) {
        for (let i = 0; i + 1 < pairs.length; i += 2) {
          const key = pdfText(await file.resolve(pairs[i]));
          const spec = await file.resolve(pairs[i + 1]);
          if (!(spec instanceof PdfDict)) continue;
          const fileName = pdfText(await file.resolve(spec.get('UF'))) ?? pdfText(await file.resolve(spec.get('F')));
          const base = fileName?.split(/[\\/]/).pop();
          if (key === name || base === name) found.add(spec);
        }
      }
      const kids = await file.resolve(node.get('Kids'));
      if (Array.isArray(kids)) {
        for (const kid of kids) {
          const child = await file.resolve(kid);
          if (child instanceof PdfDict) pending.push({ node: child, depth: depth + 1 });
        }
      }
    }
    if (found.size === 0) return { ok: true, bytes: null };
    if (found.size > 1) {
      throw new PdfError('ambiguous', `the PDF has ${found.size} attached files named ${name}`);
    }
    const [only] = found;
    const embedded = await file.resolve(only!.get('EF'));
    if (!(embedded instanceof PdfDict)) throw malformed('the attached file has no content');
    const plain = embedded.get('F');
    const unicode = embedded.get('UF');
    if (
      plain !== undefined && unicode !== undefined &&
      !(plain instanceof PdfRef && unicode instanceof PdfRef && plain.num === unicode.num)
    ) {
      throw new PdfError('ambiguous', 'the attached file has two different contents');
    }
    const stream = await file.resolve(plain ?? unicode);
    if (!(stream instanceof PdfStream)) throw malformed('the attached file has no content');
    return { ok: true, bytes: (await file.decode(stream, maxBytes)).slice() };
  } catch (err) {
    if (err instanceof PdfError) return { ok: false, kind: err.kind, detail: err.message };
    // A RangeError from deep recursion, or anything else unforeseen: the file
    // is not one this reader can vouch for.
    return { ok: false, kind: 'malformed', detail: 'the PDF could not be read' };
  }
}
