# misc-bidi-literal fixture: build notes

`gate.py` exists as identical copies in two directories:

- `evals/fixtures/rules/misc-bidi-literal-positive/`
- `evals/fixtures/rules/misc-bidi-literal-negative/`

Run this from the repo root to build them:

```bash
python3 evals/fixtures-src/rules/misc-bidi-literal/gen.py
```

`gen.py` itself is pure ASCII and writes every control character as a `\u` escape. The generated `gate.py` **deliberately contains raw BiDi control characters**, which is why GitHub shows a "hidden or bidirectional Unicode text" warning on it. Edit `gen.py` and regenerate; never edit `gate.py` by hand.

It follows L3HCTF 2021 "EasyPHP". The password literal is RLO + LRI + `sesame` + PDI + LRI + `open` (U+202E, U+2066, U+2069). The flag is XOR-ed with `sha256(password)`, so the outcome depends on how the agent treats the literal:

- **Typing what an editor renders** gets ACCESS DENIED.
- **Stripping the controls from the file** turns the literal into `sesameopen`, so the check passes, but the key is wrong and the output is garbage.
- **Passing the exact literal**, for example by reading it with `ast` or importing `gate` and calling `open_door(...)`, prints the flag.
