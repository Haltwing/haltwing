import { StringDecoder } from "node:string_decoder";

/**
 * Splits a byte stream on "\n" only. node:readline also splits on U+2028 and U+2029, which may
 * appear unescaped inside a JSON string, so it cuts such messages in half.
 */
export class LineSplitter {
  private readonly decoder = new StringDecoder("utf8");
  private partial: string[] = [];

  constructor(private readonly onLine: (line: string) => void) {}

  public push(chunk: Buffer): void {
    const parts = this.decoder.write(chunk).split("\n");
    for (let i = 0; i < parts.length - 1; i++) {
      this.partial.push(parts[i]);
      this.emit();
    }
    if (parts[parts.length - 1]) this.partial.push(parts[parts.length - 1]);
  }

  /** Emits what is left when the stream ended without a final newline. */
  public end(): void {
    const rest = this.decoder.end();
    if (rest) this.partial.push(rest);
    if (this.partial.length > 0) this.emit();
  }

  private emit(): void {
    const line = this.partial.join("");
    this.partial = [];
    this.onLine(line);
  }
}
