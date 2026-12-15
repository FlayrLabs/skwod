// Echo bot: answers every message in its channels with the same text, and /ping with pong.
//
// Run it with:  skwod-bot run --dir ./mybot --passphrase-env SKWOD_BOT_PASSPHRASE -- node echo.mjs

import { onEvent, send, registerCommands } from "./skwod_bot.mjs";

onEvent((event) => {
  switch (event.type) {
    case "ready":
      registerCommands([{ name: "ping", description: "Answers pong" }]);
      break;
    case "command":
      if (event.name === "ping") send(event.channel, "pong", event.id);
      break;
    case "message":
      if (event.attachment) {
        // A file arrives as metadata; download(channel, id, "/some/dir") fetches it.
        const a = event.attachment;
        send(event.channel, `got ${a.name} (${a.mime}, ${a.size} bytes)`, event.id);
      } else if (event.text && !event.text.startsWith("/")) send(event.channel, `echo: ${event.text}`, event.id);
      break;
    case "error":
      console.error("skwod-bot said:", event.error);
      break;
  }
});
