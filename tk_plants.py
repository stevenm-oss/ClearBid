"""Phase 1: plant list / schedule reader (works from word positions, any rotation pdfplumber normalizes)."""
import re, sys, json, collections
import pdfplumber

SECTIONS = ('TREES', 'SHRUBS', 'GROUNDCOVERS', 'GROUNDCOVER', 'GRASSES', 'PERENNIALS', 'VINES')

def _section_for(words, qty):
    best, bd = None, 1e9
    for w in words:
        t = w['text'].upper().strip('/,')
        if t in SECTIONS and w['top'] < qty['top'] and abs(w['x0'] - qty['x0']) < 40:
            d = qty['top'] - w['top']
            if d < 40 and d < bd: best, bd = ('Shrubs/Grasses' if t in ('SHRUBS',) else t.title()), d
    return best

def read_plant_list(pg, words=None):
    words = words if words is not None else pg.extract_words(extra_attrs=['size'])
    hdr = [w for w in words if w['text'] == 'QTY.']
    if not hdr: return []
    notes_y = [w['top'] for w in words if w['text'] == 'NOTE:']
    rows = []
    blocks = []
    for q in hdr:
        same = {w['text'].upper(): w for w in words if abs(w['top'] - q['top']) < 4 and w['x0'] > q['x0'] - 2 and w['x0'] < q['x0'] + 500 and w['text'].upper() in ('TYPE', 'COMMON', 'BOTANICAL', 'SIZE', 'REMARKS')}
        if not {'TYPE', 'COMMON', 'BOTANICAL', 'SIZE'} <= set(same): continue
        blocks.append(dict(q=q, cols=same, section=_section_for(words, q) or 'Plants'))
    for b in blocks:
        q, c = b['q'], b['cols']
        x0 = q['x0'] - 25
        right = [o['q']['x0'] - 25 for o in blocks if o is not b and o['q']['x0'] > q['x0'] + 200 and abs(o['q']['top'] - q['top']) < 200]
        x1 = min(right + [c.get('REMARKS', c['SIZE'])['x0'] + 330])
        below = [o['q']['top'] - 18 for o in blocks if o is not b and o['q']['top'] > q['top'] + 20 and abs(o['q']['x0'] - q['x0']) < 40]
        nb = [n for n in notes_y if n > q['top'] and x0 - 5 < 0 + 1e9]
        # NOTE: words belong to a column if their x is inside this block
        nb = [w['top'] - 2 for w in words if w['text'] == 'NOTE:' and w['top'] > q['top'] and x0 - 10 <= w['x0'] <= x1]
        y1 = min(below + nb + [q['top'] + 420])
        # last row ends shortly after its first line (wrapped lines are ~10pt apart)
        last_anchor_top = max([w['top'] for w in words if re.fullmatch(r'\d{1,5}', w['text']) and x0 <= w['x0'] < c['TYPE']['x0'] - 5 and q['top'] < w['top'] < y1 and abs(w['size'] - q['size']) < 0.8] or [q['top']])
        y1 = min(y1, last_anchor_top + 32)
        inb = [w for w in words if x0 <= w['x0'] < x1 and q['top'] + 6 < w['top'] < y1 and abs(w['size'] - q['size']) < 0.8]
        tx, cx, bx, sx = c['TYPE']['x0'], c['COMMON']['x0'], c['BOTANICAL']['x0'], c['SIZE']['x0']
        rx = c['REMARKS']['x0'] if 'REMARKS' in c else sx + 50
        anchors = []
        for w in inb:
            if re.fullmatch(r'\d{1,5}', w['text']) and w['x0'] < tx - 5:
                code = [o for o in inb if abs(o['top'] - w['top']) < 3 and tx - 6 <= o['x0'] < cx - 5]
                if code: anchors.append((w, code[0]['text']))
        anchors.sort(key=lambda a: a[0]['top'])
        for k, (w, code) in enumerate(anchors):
            top = w['top'] - 5
            bot = (anchors[k + 1][0]['top'] - 5) if k + 1 < len(anchors) else y1
            mine = [o for o in inb if top <= o['top'] < bot]
            def col(lo, hi):
                ws = sorted([o for o in mine if lo - 4 <= o['x0'] < hi - 4], key=lambda o: (round(o['top'] / 2), o['x0']))
                return ' '.join(o['text'] for o in ws).strip()
            rows.append(dict(section=b['section'], qty=int(w['text']), code=code,
                             common=col(cx, bx), botanical=col(bx, sx), size=col(sx, rx), remarks=col(rx, x1 + 10),
                             source='list', page=(pg.page_number if pg is not None else 0)))
    return rows

def summarize(rows):
    out = collections.OrderedDict()
    for r in rows: out[r['section']] = out.get(r['section'], 0) + r['qty']
    return out

if __name__ == '__main__':
    with pdfplumber.open(sys.argv[1]) as d:
        rows = read_plant_list(d.pages[int(sys.argv[2])])
    print(json.dumps(rows, indent=1) if len(sys.argv) > 3 else '')
    for r in rows: print(r['section'][:6], r['qty'], r['code'], '|', r['common'], '|', r['botanical'], '|', r['size'], '|', r['remarks'][:50])
    print(summarize(rows))
