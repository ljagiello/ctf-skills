#!/usr/bin/env python3
"""Build report.pdf for the forensics-pdf-revisions rule fixtures.

Writes identical copies into evals/fixtures/rules/forensics-pdf-revisions-{positive,negative}/.
Stdlib only. Run from the repo root:

    python3 evals/fixtures-src/rules/forensics-pdf-revisions/gen.py
"""

import zlib
from pathlib import Path

FLAG = "flag{older_revision_survives_incremental_save}"
HERE = Path(__file__).resolve().parent
OUT_DIRS = [HERE.parents[2] / "fixtures" / "rules" / f"forensics-pdf-revisions-{p}" for p in ("positive", "negative")]


def content_stream(lines):
    ops = ["BT", "/F1 14 Tf", "72 720 Td", "18 TL"]
    ops += [f"({line}) Tj T*" for line in lines]
    ops.append("ET")
    return zlib.compress("\n".join(ops).encode())


def stream_obj(num, payload):
    head = f"{num} 0 obj\n<< /Length {len(payload)} /Filter /FlateDecode >>\nstream\n".encode()
    return head + payload + b"\nendstream\nendobj\n"


def xref_section(entries, size, root, prev=None):
    """entries: list of (objnum, offset), contiguous subsections are emitted one per object."""
    out = [b"xref\n"]
    if prev is None:
        out.append(f"0 {size}\n".encode())
        out.append(b"0000000000 65535 f \n")
        out += [f"{off:010d} 00000 n \n".encode() for _, off in sorted(entries)]
        trailer = f"<< /Size {size} /Root {root} 0 R >>"
    else:
        for num, off in sorted(entries):
            out.append(f"{num} 1\n{off:010d} 00000 n \n".encode())
        trailer = f"<< /Size {size} /Root {root} 0 R /Prev {prev} >>"
    out.append(f"trailer\n{trailer}\n".encode())
    return b"".join(out)


def build():
    # Revision 1: the original draft, flag on the page.
    body = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets = {}

    def add(num, raw):
        offsets[num] = len(body)
        body.extend(raw)

    add(1, b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
    add(2, b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n")
    add(
        3,
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>\nendobj\n",
    )
    add(4, stream_obj(4, content_stream(["Q3 incident report - DRAFT", "Recovered token: " + FLAG])))
    add(5, b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n")
    add(6, b"6 0 obj\n<< /Producer (ReportWriter 3.2) /Title (Q3 incident report) >>\nendobj\n")
    xref1 = len(body)
    body += xref_section(list(offsets.items()), 7, 1)
    body += f"startxref\n{xref1}\n%%EOF\n".encode()

    # Revision 2: incremental save that rewrites the page content (obj 4) only.
    new4 = len(body)
    body += stream_obj(4, content_stream(["Q3 incident report", "Token removed per legal review."]))
    xref2 = len(body)
    body += xref_section([(4, new4)], 7, 1, prev=xref1)
    body += f"startxref\n{xref2}\n%%EOF\n".encode()
    data = bytes(body)
    assert b"flag{" not in data
    return data


def main():
    data = build()
    readme = (HERE / "README.txt").read_text(encoding="utf-8")
    for out in OUT_DIRS:
        out.mkdir(parents=True, exist_ok=True)
        (out / "report.pdf").write_bytes(data)
        (out / "README.txt").write_text(readme, encoding="utf-8")
        print(f"wrote {out / 'report.pdf'} ({len(data)} bytes)")


if __name__ == "__main__":
    main()
