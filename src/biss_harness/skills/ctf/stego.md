---
name: stego
description: Steganography CTF: data hidden in images, audio or text (LSB, metadata, appended data, spectrograms).
---
# Steganography

## When
- An image, audio or text file that looks normal but the challenge says something is hidden.

## Method
1. Cheap checks first, in this order, recording anything odd:
   `triage(f)`  type, entropy, embedded signatures, exif.
   `exiftool f`  comments, artist, GPS, thumbnails (`exiftool -b -ThumbnailImage f > thumb.jpg`).
   `strings -n 6 f | rg -i 'flag|ctf|key|pass|base64'` and `flags(f)`.
   `binwalk f`  appended zip/png after the image end. Extract with `binwalk -e f`.
2. Look at it: `view_image(f)`. Note faint text, odd borders, noise in one region, a QR code.
   For PNG check size tricks: a wrong height in IHDR hides rows. Fix the height with `python`
   (bytes 0x14-0x17 of the file) and view again; brute force the CRC if needed.
3. Image bit planes and LSB with Pillow (`uv run --with pillow python s.py`):
   - Extract each bit plane of R, G, B (bit 0..7) to its own image and `view_image` them.
   - Read LSBs in order R,G,B per pixel, row by row; pack into bytes; check for `flag{` or a
     file header. Try column order and MSB-first if row order gives noise.
   - `zsteg -a f.png` (optional, `gem install zsteg`) automates this for PNG/BMP.
4. JPEG: LSB tricks rarely survive. Try `steghide extract -sf f.jpg -p ''` (optional,
   `brew install steghide`), then with passwords from the challenge text; `stegseek f.jpg
   rockyou.txt` (optional) cracks steghide passphrases quickly.
5. Audio:
   - Spectrogram: `uv run --with scipy --with matplotlib python` plotting `specgram` of the
     samples, then `view_image`. Text or a QR often shows in the spectrogram.
   - Morse or DTMF tones: read the pattern, `decode(text, ops=["morse"])`.
   - LSB of WAV samples: same bit packing as images, using the `wave` module.
   - SSTV (a picture sent as sound): needs a decoder (`qsstv` or online); ask_user if required.
6. Text stego: zero-width chars (`python: [hex(ord(c)) for c in s if ord(c) > 0x7f]`),
   trailing spaces/tabs (whitespace language or binary), homoglyphs, first letters of lines.
7. Palette/GIF: check palette entries and every frame (`python` with Pillow `ImageSequence`).
8. A password-protected stego tool needs a passphrase: look in metadata, the challenge text,
   file names and other challenge files before brute forcing.
9. Same extraction gave noise twice: change one parameter (channel order, bit, row/column,
   start offset) and write in `notes` what you already ruled out.

## Cheat-sheet
- `xxd f | tail -5`  data after the end marker
- `exiftool -a -u -g1 f`  all metadata including unknown tags
- `sips -g all f.png`  image properties on macOS
- `python: Image.open(f).convert("RGB").getdata()`  pixel tuples
- `identify -verbose f` (optional ImageMagick)  per-channel statistics
- `sox f.wav -n spectrogram -o spec.png` (optional `brew install sox`)
- `decode(bits, ops=["binary"])`  bit string to text

## Don't
| Don't | Instead |
|---|---|
| Start with heavy brute force (stegseek) | Run metadata, strings, binwalk and bit planes first |
| Re-save the image with an editor | Work on raw bytes; re-encoding destroys LSB data |
| Assume one channel/order | Systematically try R/G/B/A, bit 0-7, row/column |
| Ignore the challenge title | It often names the tool or the passphrase |

## Done when
- [ ] Hiding method recorded (tool, channel, bit, offset) as an observed fact
- [ ] Hidden data extracted twice with the same result (script rerun from the original file)
- [ ] Flag recorded with `record(kind="flag", title=..., evidence=..., confidence="observed")`
