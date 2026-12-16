// A tiny helper for Skwod bots written in JavaScript (Node.js, standard library only).
//
// `skwod-bot run -- node your_bot.mjs` starts your program and talks to it over standard input
// and output, one JSON object per line. This module reads events, writes requests and matches
// commands. Your program never sees the bot's keys.

import { createInterface } from "node:readline";

let nextId = 1;

/** Call `handler(event)` for each event skwod-bot sends (an object with a `type`). */
export function onEvent(handler) {
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", (line) => {
    line = line.trim();
    if (!line) return;
    let event;
    try {
      event = JSON.parse(line);
    } catch {
      return;
    }
    handler(event);
  });
}

/** Send a request; returns its id. The answer arrives later as an "ok" or "error" event. */
export function request(type, fields = {}) {
  const id = nextId++;
  process.stdout.write(JSON.stringify({ ...fields, type, id }) + "\n");
  return id;
}

/** `rich`: `{ cards, rows }`, see "Cards, buttons and menus" in docs/BOTS.md. With it, text may be "". */
export const send = (channel, text, replyTo, rich = {}) => request("send", { channel, text, reply_to: replyTo ?? null, ...rich });
/** Replace one of the bot's own messages, its cards and buttons included. */
export const edit = (channel, messageId, text, rich = {}) => request("edit", { channel, message_id: messageId, text, ...rich });
/** Send a file from this computer (a chart, a log); needs the Attach Files permission. */
export const upload = (channel, path, caption, replyTo) =>
  request("upload", { channel, path, caption: caption ?? null, reply_to: replyTo ?? null });
/** Fetch the file of a message that arrived in `channel` (its event has `attachment`: name, mime,
 * size, kind, caption) into `to`, a directory or a new file's path. skwod-bot fetches, checks and
 * decrypts it; the "ok" answer carries `path`, `name`, `mime` and `size`. Your program never sees
 * the file's key. */
export const download = (channel, messageId, to) => request("download", { channel, message_id: messageId, to });
/** The same buttons and menus, turned off (for an edit once one was pressed). */
export const disabled = (rows) =>
  rows.map((row) => ({
    ...row,
    ...(row.buttons && { buttons: row.buttons.map((b) => (b.url ? b : { ...b, disabled: true })) }),
    ...(row.select && { select: { ...row.select, disabled: true } }),
  }));
export const react = (channel, messageId, emoji) => request("react", { channel, message_id: messageId, emoji });
export const registerCommands = (commands) => request("register_commands", { commands });
