"""Takeoff engine entry point: python3 run.py <pdf> <page-numbers comma list> <outdir> [settings.json]"""
import sys, os, re, json, time, collections, math
import numpy as np, cv2, pikepdf, pdfplumber
from PIL import Image, ImageDraw
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tk_pages as PG, tk_plants as PL, tk_tags as TG, tk_vector as VC, tk_symbols as SY, tk_areas as AR

LAYER_RULES = [  # (class, regex on layer name)
    ('steel_edge', r'STEEL-?EDGE|EDGING'),
    ('dg', r'(^|[-|])DG($|[-|])|GRVL-BNDY|GRAVEL-BNDY|DECOMP'),
    ('pavers', r'PAVR|PAVER(?!-?HATCH)'),
    ('open_space', r'OPEN-?HATCH'),
    ('sod', r'TURF|(^|[-|])SOD|PATT-GRND|PLNT-GRND'),
    ('synthetic', r'SYN-?TURF|ARTIF'),
]
def layer_class(name):
    if not name: return None
    for c, rx in LAYER_RULES:
        if re.search(rx, name, re.I): return c
    return None

def plan_region(paths, margin=80):
    pts = []
    for p in paths:
        L = p['layer'] or ''
        if re.search(r'PLNT|PLANT|TURF|LK-|LP-', L, re.I) and not re.search(r'TTLB|TitleBlock', L, re.I):
            pts.append(p['pts'].mean(0))
    if not pts: return None
    pts = np.array(pts); cell = 25
    gx, gy = (pts[:, 0] // cell).astype(int), (pts[:, 1] // cell).astype(int)
    W, H = gx.max() + 3, gy.max() + 3
    g = np.zeros((H, W), np.uint8); g[gy, gx] = 255
    g = cv2.dilate(g, np.ones((5, 5), np.uint8))
    n, lab, st, _ = cv2.connectedComponentsWithStats(g)
    if n <= 1: return None
    k = 1 + int(np.argmax(st[1:, cv2.CC_STAT_AREA]))
    ys, xs = np.where(lab == k)
    return [float(xs.min() * cell - margin), float(ys.min() * cell - margin), float((xs.max() + 1) * cell + margin), float((ys.max() + 1) * cell + margin)]

def canopy_ft(center, tree_paths, ft_per_pt):
    best = 0
    for p in tree_paths:
        lo, hi = p['pts'].min(0), p['pts'].max(0); w, h = hi - lo
        if w < 8 or h < 8 or max(w, h) / max(1e-6, min(w, h)) > 1.25: continue
        c = (lo + hi) / 2
        if abs(c[0] - center[0]) < 0.2 * w + 3 and abs(c[1] - center[1]) < 0.2 * w + 3 and w < 160 and w > best: best = w
    return best * ft_per_pt

def canvas(paths, box, S, th=1):
    x0, y0, x1, y1 = box; W, H = int((x1 - x0) * S) + 2, int((y1 - y0) * S) + 2
    im = np.zeros((H, W), np.uint8)
    for p in paths:
        cv2.polylines(im, [((p['pts'] - [x0, y0]) * S).astype(np.int32)], bool(p['closed']), 255, th)
    return im

def analyze_page(pdf, plumber_page, pi, info, settings):
    t0 = time.time()
    out = dict(page=pi + 1, sheet=info.get('sheet'), title=info.get('title'), cls=info.get('cls'), scale_ft_per_in=info.get('scale_ft_per_in'),
               rows=[], checks=[], notes=[], overlay=None)
    if not info['vector']:
        out['notes'].append('No vector data on this page (scanned image). Text and legend only - no measured numbers. Mark everything "verify".')
        try:
            words = plumber_page.extract_words(extra_attrs=['size'])
            for x in PL.read_plant_list(plumber_page, words):
                out['rows'].append(dict(item=('%s (%s)' % (x['common'], x['botanical'])).strip(), code=x['code'], qty=x['qty'], unit='ea', size=x['size'], group=x['section'], notes=x['remarks'],
                                        source='list', verify=True, verify_reason='no vector data - list quantities were not checked against the plan'))
        except Exception:
            pass
        return out
    ftin = info.get('scale_ft_per_in') or settings.get('scale_ft_per_in')
    if not ftin:
        out['notes'].append('Scale not found on this page. Enter the scale (feet per drawing inch) to get measurements.')
        return out
    fpp = ftin / 72.0; sqf = fpp * fpp
    ex = VC.extract_page(pdf, pi); paths = ex['paths']; W, H = ex['width'], ex['height']
    out['n_paths'] = len(paths)
    layered = any(p['layer'] for p in paths)
    words = plumber_page.extract_words(extra_attrs=['size'])
    plumber_page.flush_cache()
    region = settings.get('plan_region') or plan_region(paths)
    out['plan_region'] = region
    inreg = (lambda x, y: True) if not region else (lambda x, y: region[0] <= x <= region[2] and region[1] <= y <= region[3])
    marks = []   # (x,y,group)
    fills = []   # (mask, bbox, color, label)

    # ---------- plant list + tags ----------
    rows_list = []
    try: rows_list = PL.read_plant_list(plumber_page, words)
    except Exception as e: out['notes'].append('plant list reader failed: %s' % e)
    if rows_list:
        codes = {r['code'] for r in rows_list}
        # exclusion: plant list table bbox (words in it are not tags)
        hdr = [w for w in words if w['text'] == 'QTY.']
        ex_rect = []
        tags = TG.read_tags(plumber_page, codes, exclude=ex_rect, words=words)
        tags = [t for t in tags if inreg(t['x'], t['y'])]
        s = TG.sum_tags(tags)
        ntag = collections.Counter(t['code'] for t in tags)
        for r in rows_list:
            plan = s.get(r['code'], 0); diff = plan - r['qty']
            size = r['size']; note = r['remarks']
            out['rows'].append(dict(item=('%s (%s)' % (r['common'], r['botanical'])).strip(), code=r['code'], qty=r['qty'], unit='ea', size=size, group=r['section'],
                                    notes=note, source='list', plan_qty=plan, diff=diff, tags=ntag.get(r['code'], 0),
                                    verify=bool(diff) , verify_reason=('plan tags total %d, list says %d' % (plan, r['qty'])) if diff else ''))
        for t in tags: marks.append((t['x'], t['y'], 'tag'))
        out['tag_count'] = len(tags)
    # ---------- symbol counts (trunk/center marks) ----------
    trunk = collections.defaultdict(list)
    for p in paths:
        L = p['layer'] or ''
        if re.search(r'TRNK', L, re.I) and inreg(*p['pts'].mean(0)): trunk[L].append(p)
    tree_paths = [p for p in paths if p['layer'] and re.search(r'TREE', p['layer'], re.I) and not re.search(r'TRNK', p['layer'], re.I)]
    sym_total = collections.Counter()
    for L, ps in trunk.items():
        kind = 'Tree' if re.search(r'TREE', L, re.I) else ('Shrub' if re.search(r'SHRB|SHRUB', L, re.I) else 'Plant')
        cl = [c for c in SY.cluster(ps) if inreg(*c['center'])]
        grp = collections.defaultdict(list)
        for c in cl: grp[SY.signature(c)].append(c)
        if kind == 'Tree':
            for k, (sig, cs) in enumerate(sorted(grp.items(), key=lambda kv: -len(kv[1]))):
                cf = float(np.median([canopy_ft(c['center'], tree_paths, fpp) for c in cs[:25]])) if tree_paths else 0
                nm = 'Tree symbol %s' % chr(65 + k)
                out['rows'].append(dict(item=nm + ' (name it from the legend)', qty=len(cs), unit='ea', size='', group='Trees',
                                        notes='%d marks per symbol, %.1f x %.1f ft%s; layer %s' % (sig[0], sig[1] * fpp, sig[2] * fpp, (', canopy about %d ft' % round(cf)) if cf else '', L.split('|')[-1]),
                                        source='plan', verify=True, verify_reason='symbol group - confirm species/caliper against the legend'))
                for c in cs: marks.append((c['center'][0], c['center'][1], 'tree'))
                sym_total['trees'] += len(cs)
        else:
            # shrub symbol = trunk marks that are the center of a shrub circle; tiny variants are sub-parts: cluster at larger radius
            tot = len(cl); sym_total['shrubs'] += tot
            out['rows'].append(dict(item='Shrubs (symbol count)', qty=tot, unit='ea', size='', group='Shrubs', notes='counted from center marks on layer %s' % L.split('|')[-1],
                                    source='plan', verify=True, verify_reason='symbol count - confirm size/species from the legend'))
            for c in cl: marks.append((c['center'][0], c['center'][1], 'shrub'))
    out['summary'] = dict(sym_total)
    # ---------- areas / linear by layer class ----------
    by_class = collections.defaultdict(list)
    for p in paths:
        c = layer_class(p['layer'])
        if c and inreg(*p['pts'].mean(0)): by_class[c].append(p)
    S = 4
    box = region or (0, 0, W, H)
    box = (max(0, box[0]), max(0, box[1]), min(W, box[2]), min(H, box[3]))
    OVW = 2000; osc = OVW / W
    def mask_to_fill(mask, color, label):
        small = cv2.resize(mask, (max(1, int((box[2] - box[0]) * osc)), max(1, int((box[3] - box[1]) * osc))), interpolation=cv2.INTER_AREA)
        fills.append((small, box, color, label))
    # steel edge
    if by_class.get('steel_edge'):
        segs = [AR.plen(p['pts']) for p in by_class['steel_edge']]
        tot = sum(l for l in segs if l > 4) * fpp
        out['rows'].append(dict(item='Steel edge', qty=round(tot), unit='LF', size='', group='Edging', notes='sum of segments, %d short tick marks ignored' % sum(1 for l in segs if l <= 4), source='measured', verify=False))
    # DG, pavers (closed polygons or chained loops)
    for cls, label, unit_item in (('dg', 'Decomposed granite (DG)', 'DG'), ('pavers', 'Pavers', 'Pavers')):
        ps = by_class.get(cls, [])
        if not ps: continue
        closed = [p for p in ps if p['closed']]
        polys = [p['pts'] for p in closed] + AR.chain_loops(ps)
        tot = sum(AR.shoelace(q) for q in polys) * sqf
        if tot <= 0:
            continue
        note = '%d outlines' % len(polys)
        row = dict(item=label, qty=round(tot), unit='SF', size='', group='Hardscape/Surfacing', notes=note, source='measured', verify=False)
        out['rows'].append(row)
        m = np.zeros((int((box[3] - box[1]) * osc) + 2, int((box[2] - box[0]) * osc) + 2), np.uint8)
        for q in polys: cv2.fillPoly(m, [((q - [box[0], box[1]]) * osc).astype(np.int32)], 255)
        fills.append((m, box, (255, 140, 0) if cls == 'dg' else (30, 90, 200), label))
        if cls == 'dg':
            wid = settings.get('dg_strip_width_ft')
            if wid:
                out['rows'].append(dict(item='DG strip (%.0f in. wide)' % (wid * 12), qty=round(tot / wid), unit='LF', size='', group='Edging', notes='area / width', source='measured', verify=False))
    # open space area (chained outline)
    if by_class.get('open_space'):
        loops = AR.chain_loops(by_class['open_space'])
        cl = [p['pts'] for p in by_class['open_space'] if p['closed']]
        polys = loops + cl
        if polys:
            a = max(AR.shoelace(q) for q in polys) * sqf
            out['rows'].append(dict(item='Open space area', qty=round(a), unit='SF', size='', group='Areas', notes='outline built from %d segments' % len(by_class['open_space']), source='measured', verify=False))
            out['_open_space_sf'] = a
    # stipple sod and hatch beds with kernel range
    sodpaths = by_class.get('sod', [])
    if sodpaths:
        dots = [p for p in sodpaths if AR.plen(p['pts']) < 0.5]
        lines = [p for p in sodpaths if AR.plen(p['pts']) >= 4]
        if dots:
            from scipy.spatial import cKDTree
            cc = np.array([p['pts'][0] for p in dots])
            dd, _ = cKDTree(cc).query(cc, k=2)
            sp = float(np.percentile(dd[:, 1], 90))          # dot spacing (pt)
            mult = settings.get('kernel_multiples') or [4.5, 5, 5.5, 6]
            kfts = [round(m * sp * fpp, 1) for m in mult]       # closing sizes in feet
            im = canvas(dots, box, S, 1)
            vals = []; mid_mask = None
            for ki, kft in enumerate(kfts):
                kk = max(3, int(round(kft / fpp * S)) | 1)
                cl_ = cv2.morphologyEx(im, cv2.MORPH_CLOSE, cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (kk, kk)))
                vals.append(float((cl_ > 0).sum()) / S / S * sqf)
                if ki == len(kfts) // 2: mid_mask = cl_
                del cl_
            mid = float(np.median(vals))
            out['rows'].append(dict(item='Sod (stipple coverage)', qty=round(mid), unit='SF', size='', group='Areas', notes='range %d-%d SF over 4 closing sizes (%s ft = 4.5-6x the dot spacing)' % (min(vals), max(vals), '/'.join(str(k) for k in kfts)), source='measured', verify=True,
                                    verify_reason='stipple area depends on the closing size (%.0f%% spread)' % (100 * (max(vals) - min(vals)) / max(1, mid)), range=[round(min(vals)), round(max(vals))]))
            mask_to_fill(mid_mask, (60, 180, 75), 'Sod'); del mid_mask, im
        if lines:
            im = canvas(lines, box, S, 1)
            vals = []
            for kft in [3, 4, 5, 6]:
                kk = max(3, int(round(kft / fpp * S)) | 1)
                cl_ = cv2.morphologyEx(im, cv2.MORPH_CLOSE, cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (kk, kk)))
                vals.append(float((cl_ > 0).sum()) / S / S * sqf)
            mid = float(np.median(vals))
            out['rows'].append(dict(item='Beds (parallel-line hatch)', qty=round(mid), unit='SF', size='', group='Areas', notes='range %d-%d SF' % (min(vals), max(vals)), source='measured', verify=True,
                                    verify_reason='hatch area depends on the closing size', range=[round(min(vals)), round(max(vals))]))
            mask_to_fill(cl_, (170, 60, 170), 'Beds'); del im, cl_
    if not layered:
        # flattened PDF: summarise by pen style so the user can map them
        pen = collections.Counter((p['sc'], p['fc'], p['lw']) for p in paths)
        out['notes'].append('This page has no CAD layers (flattened). Showing pen-style groups only; areas are not classified automatically - verify.')
        out['pen_groups'] = [dict(stroke=k[0], fill=k[1], width=k[2], count=v) for k, v in pen.most_common(15)]
    # ---------- checks ----------
    txt = ' '.join(w['text'] for w in words)
    # (1) labeled area on the sheet vs measured open-space polygon / any labeled SF figure
    if '_open_space_sf' in out:
        for m in re.finditer(r'([\d,]{3,9})\s*SF', txt):
            lab = float(m.group(1).replace(',', ''))
            if 0.7 < out['_open_space_sf'] / lab < 1.3:
                err = (out['_open_space_sf'] - lab) / lab * 100
                out['checks'].append(dict(name='Labeled area', detail='sheet says %s SF, measured %d SF' % (m.group(1), round(out['_open_space_sf'])), error_pct=round(err, 2), warn=abs(err) > 3)); break
    # (2) graphic scale bar: label "0" then increasing numbers on one row
    nums = [w for w in words if re.fullmatch(r'\d{1,3}', w['text'])]
    best = None
    for z in [w for w in nums if w['text'] == '0']:
        row = sorted([w for w in nums if abs(w['top'] - z['top']) < 3 and w['x0'] >= z['x0']], key=lambda w: w['x0'])
        vals = [int(w['text']) for w in row]
        if len(vals) >= 3 and vals == sorted(vals) and vals[0] == 0 and vals[-1] > 0:
            near = any(re.search('SCALE', w['text'], re.I) and abs(w['top'] - z['top']) < 80 and abs(w['x0'] - z['x0']) < 150 for w in words)
            if near: best = (z, row[-1], vals[-1])
    if best:
        z, l, v = best
        pts = ((l['x0'] + l['x1']) / 2) - ((z['x0'] + z['x1']) / 2)
        measured_ft_per_pt = v / pts; err = (measured_ft_per_pt - fpp) / fpp * 100
        out['checks'].append(dict(name='Graphic scale bar', detail='bar 0-%d ft spans %.1f pt; sheet scale implies %.1f pt' % (v, pts, v / fpp), error_pct=round(err, 2), warn=abs(err) > 3))
    if not out['checks']:
        out['checks'].append(dict(name='Scale check', detail='No labeled area or scale bar found to check against - verify the scale by hand.', error_pct=None, warn=True))
    # (3) list vs plan diffs
    diffs = [r for r in out['rows'] if r.get('diff')]
    if rows_list:
        out['checks'].append(dict(name='List vs plan tags', detail='%d of %d plant codes differ' % (len(diffs), len(rows_list)), error_pct=None, warn=bool(diffs)))
    out.pop('_open_space_sf', None)
    # ---------- overlay ----------
    out['_overlay'] = dict(paths=paths, W=W, H=H, marks=marks, fills=fills, box=box, S=S, region=region)
    out['seconds'] = round(time.time() - t0, 1)
    return out

def make_overlay(o, path, width_px=2000):
    d = o.pop('_overlay'); W, H = d['W'], d['H']; sc = width_px / W
    im = Image.new('RGB', (int(W * sc), int(H * sc)), 'white'); dr = ImageDraw.Draw(im, 'RGBA')
    for p in d['paths']:
        L = p['layer'] or ''
        if re.search(r'TTLB|TitleBlock|SEAL|TEXT|ANNO|BLDG-GUTS|TOPO', L, re.I): continue
        xy = [(float(x) * sc, float(y) * sc) for x, y in p['pts']]
        if len(xy) >= 2: dr.line(xy, fill=(185, 185, 185, 255), width=1)
    for mask, box, color, label in d['fills']:
        small = mask
        layer = Image.new('RGBA', im.size, (0, 0, 0, 0))
        a = Image.fromarray(((small > 40) * 110).astype(np.uint8))
        col = Image.new('RGBA', a.size, color + (255,)); col.putalpha(a)
        layer.paste(col, (int(box[0] * sc), int(box[1] * sc)))
        im = Image.alpha_composite(im.convert('RGBA'), layer).convert('RGB')
    dr = ImageDraw.Draw(im)
    cols = {'tree': (220, 0, 0), 'shrub': (0, 90, 220), 'tag': (200, 0, 200)}
    for x, y, g in d['marks']:
        r = 5 if g == 'tree' else (3 if g == 'shrub' else 7)
        dr.ellipse([x * sc - r, y * sc - r, x * sc + r, y * sc + r], outline=cols.get(g, (0, 0, 0)), width=2)
    im.save(path, optimize=True)
    return path

def main():
    pdf_path, pagesel, outdir = sys.argv[1], sys.argv[2], sys.argv[3]
    settings = json.load(open(sys.argv[4])) if len(sys.argv) > 4 else {}
    os.makedirs(outdir, exist_ok=True)
    scan = os.path.join(os.path.dirname(os.path.abspath(pdf_path)), 'scan.json')
    if pagesel == 'scan':
        infos = PG.read_pages(pdf_path)
        json.dump(dict(pages=infos), open(os.path.join(outdir, 'result.json'), 'w'))
        json.dump(infos, open(scan, 'w'))
        print('ok'); return
    infos = json.load(open(scan)) if os.path.exists(scan) else PG.read_pages(pdf_path)
    sel = [int(x) for x in pagesel.split(',')] if pagesel != 'all' else [i['page'] for i in infos if i['cls'].startswith(('landscape', 'irrigation'))]
    pdf = pikepdf.open(pdf_path)
    res = dict(pages=infos, takeoffs=[])
    with pdfplumber.open(pdf_path) as d:
        for pno in sel:
            o = analyze_page(pdf, d.pages[pno - 1], pno - 1, infos[pno - 1], settings)
            if '_overlay' in o:
                o['overlay'] = 'overlay_p%d.png' % pno
                make_overlay(o, os.path.join(outdir, o['overlay']))
            res['takeoffs'].append(o)
    json.dump(res, open(os.path.join(outdir, 'result.json'), 'w'), indent=1, default=lambda x: float(x) if isinstance(x, (np.floating, np.integer)) else str(x))
    print('ok')

if __name__ == '__main__':
    main()
