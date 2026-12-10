import hashlib
import pathlib
import sys

LEVELS = {"19888": "640", "31296": "976", "43088": "1344"}
VARIANTS = {"FrodoKEM": "frodo", "eFrodoKEM": "efrodo"}


def digest(value):
    return hashlib.sha3_256(bytes.fromhex(value)).hexdigest()


def vectors(path):
    entry = {}
    for line in path.read_text().splitlines():
        if " = " not in line:
            continue
        key, value = line.split(" = ")
        entry[key] = value
        if key == "ss":
            yield entry
            entry = {}


def convert(path, variant):
    stem = path.stem.removeprefix("PQCkemKAT_")
    size, _, prg = stem.partition("_")
    name = f"{VARIANTS[variant]}{LEVELS[size]}_{prg or 'aes'}"
    lines = [
        " ".join(
            [
                v["count"],
                v["seed"].lower(),
                digest(v["pk"]),
                digest(v["sk"]),
                digest(v["ct"]),
                v["ss"].lower(),
            ]
        )
        for v in vectors(path)
    ]
    assert len(lines) == 100, f"{path} has {len(lines)} vectors"
    out = pathlib.Path(__file__).parent / f"{name}.txt"
    out.write_text("\n".join(lines) + "\n")
    print(out.name)


def main():
    root = pathlib.Path(sys.argv[1])
    for variant in VARIANTS:
        for path in sorted((root / variant / "KAT").glob("*.rsp")):
            convert(path, variant)


main()
