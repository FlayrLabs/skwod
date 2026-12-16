# Voice notes (design, 0.57)

Status: design only. Planned for 0.57. No server, core or wire change.

**In one sentence:** hold the microphone button to record a short voice message and send it in any
channel or conversation, like the popular chat apps.

## Design

- A voice note is an **ordinary encrypted attachment** (Signal's attachment scheme, the existing
  upload path): a fresh key per file, padded to size buckets, the key and digest inside the
  end-to-end encrypted message. Channels link the blob to the message; direct messages carry a
  download token, as for any file.
- **Format:** AAC-LC in an MP4 container (`audio/mp4`, `.m4a`), mono, 32 kb/s, 24 kHz. Both
  platforms record and play it natively. Longest note: 15 minutes (about 3.6 MB).
- **Descriptor:** the existing attachment JSON with `kind: "audio"` (a value every shipped app
  already decodes) and one new optional object:

  ```json
  "voice": { "ms": 12840, "wave": "<base64, at most 64 bytes>" }
  ```

  `ms` is the length; `wave` is up to 64 loudness samples (0 to 255) for the bar drawing. The
  file is named `Voice message.m4a`. A new `kind` value was rejected: the Apple app decodes `kind`
  as a closed set, so an unknown value would make older apps fail to read the whole descriptor.
- **Receivers treat `voice` as hostile input:** `ms` clamped to 0 to 15 minutes (the real length
  comes from the decoded file), `wave` cut to 64 samples, anything else ignored. A shared test
  vector file, used by both apps, pins this.
- **Recording:** press and hold (iPhone, iPad, Android) or click to start and stop (Mac); slide to
  cancel, lock to keep recording hands-free; a preview with play and delete before sending on
  the Mac and when locked. The recording is written to the app's private temporary folder and
  removed after the upload finishes or the note is canceled. It never goes to the photo library or
  the clipboard.
- **Playback:** play or pause, a seek bar over the wave, the time, and speed 1x, 1.5x, 2x.
  Playing goes on when the conversation scrolls. On iPhone it follows the silent switch rule the
  app already uses for media.
- **Downloads:** the note follows the picture rule (fetched when the message syncs, never on a
  metered or Low Data connection), so its download time does not say when someone listened.
- **Notifications** say "Voice message". No transcription in this version (on-device
  transcription could come later; nothing would leave the device).

## Threat model

Same as any attachment. Defends the audio from the host and the network. Does not defend against
a recipient who records or forwards it. The new parsing surface is the `voice` object, which is
bounded and treated as untrusted.

## What the host learns

That a message has one attachment of a given padded size, as for any file. It does not learn that
it is audio or a voice note.

## Wire and storage changes

None on the wire beyond the optional `voice` key inside the encrypted descriptor. No server or
core storage change.

## FFI changes

None. Recording, encoding and the waveform are done by each app with the platform's own audio
frameworks.

## Migration and older clients

Older apps ignore the unknown `voice` key and show an audio file named "Voice message.m4a" that
plays with their existing audio player. Nothing breaks either way.

## Test plan

- Shared vectors: valid note, missing `voice`, `ms` negative or huge, `wave` too long, not base64,
  wrong types: nothing crashes and the limits hold.
- Apps: record, cancel, lock, send in a channel, a group and a 1:1; the temporary file is gone
  after send and after cancel; an older build plays the note as a file; a note from an older build
  (no `voice`) plays as a file.
- Size and length limits; microphone permission denied shows the system path to allow it.
