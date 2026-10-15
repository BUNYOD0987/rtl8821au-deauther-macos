#!/usr/bin/env python3
"""Generate Sources/RTL8821AU/Tables.swift from the FreeBSD rtwn r21a_priv.h init tables.

Usage: python3 -I tools/gen_tables.py
Input : reference/freebsd-rtwn/sys/dev/rtwn/rtl8821a/r21a_priv.h   (BSD licensed, see COMMIT)
Output: Sources/RTL8821AU/Tables.swift
Pure text transformation: nothing from the reference tree is executed.
"""
import re, sys, os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "reference/freebsd-rtwn/sys/dev/rtwn/rtl8821a/r21a_priv.h")
OUT = os.path.join(ROOT, "Sources/RTL8821AU/Tables.swift")
COND = {"R21A_COND_EXT_PA_5G": 0x01, "R21A_COND_EXT_LNA_5G": 0x02,
        "R21A_COND_BOARD_DEF": 0x04, "R21A_COND_BT": 0x08}

text = open(SRC).read()
text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)  # strip comments

def num(tok):
    return int(tok, 0)

# ---- plain arrays
arrays = {}
# Arrays may be declared one per statement or chained ("}, name[] = {"). Their bodies contain no
# nested braces, so a flat match is enough; struct tables also match but are never looked up here.
for m in re.finditer(r"(\w+)\[\]\s*=\s*\{([^{}]*)\}", text):
    arrays[m.group(1)] = [num(t) for t in re.findall(r"0x[0-9a-fA-F]+|\b\d+\b", m.group(2))]

# ---- MAC prog
m = re.search(r"struct rtwn_mac_prog\s+(\w+)\[\]\s*=\s*\{(.*?)\};", text, re.S)
mac_name = m.group(1)
mac = [(num(a), num(b)) for a, b in re.findall(r"\{\s*(0x[0-9a-fA-F]+)\s*,\s*(0x[0-9a-fA-F]+)\s*\}", m.group(2))]

# ---- conditional progs: tiny recursive descent parser over tokens
TOK = re.compile(r"\s*(0x[0-9a-fA-F]+|\w+|[{}(),&|])")
def tokenize(s):
    pos, out = 0, []
    while pos < len(s):
        m = TOK.match(s, pos)
        if not m:
            if s[pos:].strip() == "": break
            raise SystemExit("tokenize error near: " + s[pos:pos+40])
        out.append(m.group(1)); pos = m.end()
    return out

def parse_group(t, i):
    """t[i] == '{'; returns (fields, next_i) where fields is a list of token lists split at depth-0 commas."""
    assert t[i] == "{", t[i]
    i += 1; depth = 0; fields = [[]]
    while True:
        tok = t[i]
        if tok == "{" or tok == "(":
            depth += 1; fields[-1].append(tok)
        elif tok == "}" or tok == ")":
            if depth == 0 and tok == "}":
                return [f for f in fields if f], i + 1
            depth -= 1; fields[-1].append(tok)
        elif tok == "," and depth == 0:
            fields.append([])
        else:
            fields[-1].append(tok)
        i += 1

def eval_cond(tokens):
    """tokens inside { A | B, C, 0 } -> list of ints (already split on commas by caller)."""
    val = 0
    for tk in tokens:
        if tk == "|": continue
        val |= COND[tk] if tk in COND else num(tk)
    return val

def parse_prog(fields, kind):
    # fields: [count, regs?, vals, conds, next]
    idx = 0
    count = fields[idx]; idx += 1
    regs = None
    if kind in ("bb", "rf"):
        regs = fields[idx]; idx += 1
    vals = fields[idx]; idx += 1
    conds_f = fields[idx]; idx += 1
    nxt = fields[idx] if idx < len(fields) else ["NULL"]
    if count == ["0"]:
        return None  # sentinel
    cname = [x for x in count if x not in ("nitems", "(", ")")][0]
    rname = [x for x in regs if x not in ("NULL",)][0] if regs else None
    vname = [x for x in vals if x != "NULL"][0]
    # conditions are '{' a '|' b ',' c ... '}' as a flat token list
    inner = conds_f[1:-1] if conds_f and conds_f[0] == "{" else conds_f
    cond_list, cur = [], []
    for tk in inner:
        if tk == ",": cond_list.append(eval_cond(cur)); cur = []
        else: cur.append(tk)
    if cur: cond_list.append(eval_cond(cur))
    alt = {"conds": cond_list or [0], "regs": arrays[rname] if rname else [], "vals": arrays[vname]}
    chain = [alt]
    if nxt and nxt[0] == "&":
        j = nxt.index("{")
        sub_fields, _ = parse_group(nxt, j)
        sub = parse_prog(sub_fields, kind)
        if sub: chain += sub
    return chain

def parse_table(kind):
    m = re.search(r"struct rtwn_%s_prog\s+(\w+)\[\]\s*=\s*\{" % kind, text)
    name = m.group(1)
    start = m.end() - 1
    toks = tokenize(text[start:text.index("\n};", start) + 2])
    # toks begins with '{' ... '}' ';'
    items, _ = parse_group(toks, 0)
    progs = []
    for it in items:
        # each item is a token list starting with '{'
        fields, _ = parse_group(it, 0)
        chain = parse_prog(fields, kind)
        if chain: progs.append(chain)
    return name, progs

bb_name, bb = parse_table("bb")
agc_name, agc = parse_table("agc")
rf_name, rf = parse_table("rf")

# sanity checks
for chain in bb + rf:
    for a in chain: assert len(a["regs"]) == len(a["vals"]), (len(a["regs"]), len(a["vals"]))

def sw_alts(progs, with_regs):
    lines = ["["]
    for chain in progs:
        lines.append("    [")
        for a in chain:
            regs = ", ".join("0x%x" % r for r in a["regs"])
            vals = ", ".join("0x%x" % v for v in a["vals"])
            lines.append("        TableAlt(conds: [%s],\n                 regs: [%s],\n                 vals: [%s])," %
                         (", ".join(str(c) for c in a["conds"]), regs, vals))
        lines.append("    ],")
    lines.append("]")
    return "\n".join(lines)

out = []
out.append("// GENERATED by tools/gen_tables.py from FreeBSD sys/dev/rtwn/rtl8821a/r21a_priv.h. Do not edit by hand.")
out.append("// Source is BSD licensed (Copyright (c) 2016 Andriy Voskoboinyk). Commit pinned in reference/freebsd-rtwn/COMMIT.")
out.append("")
out.append("/// One alternative of a conditional init table. The first alternative in a chain whose")
out.append("/// `conds` match the board configuration is the one that is applied (a condition list of [0] always matches).")
out.append("struct TableAlt {")
out.append("    let conds: [UInt8]")
out.append("    let regs: [UInt16]   // empty for AGC tables (single register)")
out.append("    let vals: [UInt32]")
out.append("}")
out.append("")
out.append("enum Tables {")
out.append("    static let mac: [(reg: UInt16, val: UInt8)] = [")
for i in range(0, len(mac), 4):
    out.append("        " + " ".join("(0x%x, 0x%02x)," % (r, v) for r, v in mac[i:i+4]))
out.append("    ]")
out.append("")
out.append("    /// Baseband: [chain of alternatives], applied in order; each value goes to its register.")
out.append("    static let bb: [[TableAlt]] = " + sw_alts(bb, True).replace("\n", "\n    "))
out.append("")
out.append("    /// AGC: each value is written to BB register 0x81c.")
out.append("    static let agc: [[TableAlt]] = " + sw_alts(agc, False).replace("\n", "\n    "))
out.append("")
out.append("    /// RF (chain 0): reg > 0xf8 means \"delay vals[i] microseconds\"; otherwise an RF register write.")
out.append("    static let rf: [[TableAlt]] = " + sw_alts(rf, True).replace("\n", "\n    "))
out.append("}")
open(OUT, "w").write("\n".join(out) + "\n")
print("mac entries:", len(mac))
print("bb chains:", [(len(c), len(c[0]["regs"])) for c in bb])
print("agc chains:", [[len(a["vals"]) for a in c] for c in agc])
print("rf chains:", [[(a["conds"], len(a["regs"])) for a in c] for c in rf])
