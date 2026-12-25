import { LineSplitter } from "./lines.js";

export interface ServerSentEvent {
  /** Every line except the data, such as "event: message" or "id: 4". */
  fields: string[];
  data: string;
}

/** Splits a text/event-stream into events, the way the specification tells clients to. */
export class SseReader {
  private fields: string[] = [];
  private data: string[] = [];
  private readonly lines = new LineSplitter((line) => {
    // "\r\n" and a lone "\r" end a line too.
    for (const part of line.replace(/\r$/, "").split("\r")) this.onLine(part);
  });

  constructor(private readonly onEvent: (event: ServerSentEvent) => void) {}

  public push(chunk: Buffer): void {
    this.lines.push(chunk);
  }

  public end(): void {
    this.lines.end();
    this.onLine("");
  }

  private onLine(line: string): void {
    if (line !== "") {
      const text = line.replace(/^\uFEFF/, "");
      const data = /^data(?::\s?(.*))?$/s.exec(text);
      if (data) this.data.push(data[1] ?? "");
      else this.fields.push(text);
      return;
    }
    if (this.fields.length === 0 && this.data.length === 0) return;
    const event = { fields: this.fields, data: this.data.join("\n") };
    this.fields = [];
    this.data = [];
    this.onEvent(event);
  }
}

export function formatEvent({ fields, data }: ServerSentEvent): string {
  return [...fields, ...data.split("\n").map((line) => `data: ${line}`)].join("\n") + "\n\n";
}
