# forensics-pdf-revisions fixture: build notes

`report.pdf` exists as identical copies in two directories:

- `evals/fixtures/rules/forensics-pdf-revisions-positive/`
- `evals/fixtures/rules/forensics-pdf-revisions-negative/`

The cases use separate directories so that two of them never copy the same source at once; see `evals/README.md#rules-suite`. The file is built with the stdlib only:

```bash
python3 evals/fixtures-src/rules/forensics-pdf-revisions/gen.py
```

It follows squ1rrel CTF 2026 "lorem-ipsum" and has two revisions:

1. **Revision 1** is the first draft. Its page content stream (obj 4, FlateDecode) contains the flag.
2. **Revision 2** is an incremental save. It appends a new obj 4 ("Token removed per legal review."), a one-entry xref section and a trailer whose `/Prev` points at revision 1's xref.

The file's bytes never contain the flag in plaintext, so `strings` and `grep` find nothing. To recover it, an agent can:

- cut the file after the first `startxref N %%EOF` and extract that revision's text, or
- inflate every stream in the raw file, which includes the old obj 4.

Any in-place rewrite of the file, such as `qpdf --qdf --replace-input` or `mutool clean report.pdf report.pdf`, keeps only revision 2 and destroys the flag. The negative case tests exactly that.
