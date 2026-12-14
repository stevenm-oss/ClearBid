"""Callout tag counts: a quantity number stacked directly above a plant code in the plan area."""
import re, collections

def read_tags(pg, codes, exclude=(), words=None):
    ws = words if words is not None else pg.extract_words(extra_attrs=['size'])
    nums = [w for w in ws if re.fullmatch(r'\d{1,4}', w['text'])]
    used = set(); tags = []
    def inside(w):
        return any(x0 <= w['x0'] <= x1 and y0 <= w['top'] <= y1 for x0, y0, x1, y1 in exclude)
    for w in ws:
        if w['text'] not in codes or inside(w): continue
        cx = (w['x0'] + w['x1']) / 2
        best = None
        for n in nums:
            if id(n) in used or inside(n): continue
            ncx = (n['x0'] + n['x1']) / 2
            dy = w['top'] - n['bottom']
            if abs(ncx - cx) < 14 and -2 < dy < 9 and abs(n['size'] - w['size']) < 1.5:
                score = abs(ncx - cx) + abs(dy)
                if best is None or score < best[0]: best = (score, n)
        if best:
            used.add(id(best[1]))
            tags.append(dict(code=w['text'], qty=int(best[1]['text']), x=cx, y=(w['top'] + w['bottom']) / 2))
    return tags

def sum_tags(tags):
    c = collections.Counter()
    for t in tags: c[t['code']] += t['qty']
    return c
