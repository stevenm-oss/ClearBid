"""Phase 2: vector extraction. Walks the page content stream (q/Q/cm, m l c v y re h, S f B n, Do forms,
optional-content layers) and returns every path in DISPLAY points (top-left origin, rotation applied)."""
import sys, math, collections, pickle
import numpy as np
import pikepdf
from pikepdf import Name

PAINT = {'S': (1, 0, 0), 's': (1, 0, 1), 'f': (0, 1, 0), 'F': (0, 1, 0), 'f*': (0, 1, 0), 'B': (1, 1, 0), 'B*': (1, 1, 0),
         'b': (1, 1, 1), 'b*': (1, 1, 1), 'n': (0, 0, 0)}

def display_matrix(page):
    mb = [float(x) for x in page.get('/MediaBox', page.MediaBox)]
    x0, y0, x1, y1 = mb
    W, H = x1 - x0, y1 - y0
    R = int(page.get('/Rotate', 0) or 0) % 360
    # (u,v) = a*x + c*y + e, b*x + d*y + f
    if R == 0:   m = (1, 0, 0, -1, -x0, y1)
    elif R == 90:  m = (0, 1, 1, 0, -y0, -x0)
    elif R == 180: m = (-1, 0, 0, 1, x1, -y0)
    else:          m = (0, -1, -1, 0, y1, x1)
    # m as (a,b,c,d,e,f): u=a*x+c*y+e ; v=b*x+d*y+f
    if R == 0:   m = (1, 0, 0, -1, -x0, y1)
    elif R == 90:  m = (0, 1, 1, 0, -y0, -x0)
    elif R == 180: m = (-1, 0, 0, 1, x1, -y0)
    else:          m = (0, -1, -1, 0, y1, x1)
    dw, dh = (H, W) if R in (90, 270) else (W, H)
    return m, dw, dh, R

def mmul(m, n):  # apply m first, then n   (PDF convention: [m] x [n])
    a, b, c, d, e, f = m; A, B, C, D, E, F = n
    return (a*A + b*C, a*B + b*D, c*A + d*C, c*B + d*D, e*A + f*C + E, e*B + f*D + F)

def col(vals):
    return tuple(round(float(v), 3) for v in vals)

def bez(p0, p1, p2, p3, n=5):
    t = np.linspace(0, 1, n + 1)[1:, None]
    p0, p1, p2, p3 = map(np.array, (p0, p1, p2, p3))
    return ((1-t)**3 * p0 + 3*(1-t)**2*t*p1 + 3*(1-t)*t**2*p2 + t**3*p3).tolist()

class Walker:
    def __init__(self, base, maxpaths=2_000_000):
        self.base = base; self.paths = []; self.images = []; self.maxpaths = maxpaths
        self.stats = collections.Counter()

    def run(self, ops, res, ctm, st, depth=0):
        stack = []; mc = []   # marked content stack: layer name or None
        path = []; cur = None; cpt = None
        st = dict(st)
        for operands, op in ops:
            o = str(op)
            if o == 'q': stack.append((ctm, dict(st)))
            elif o == 'Q':
                if stack: ctm, st = stack.pop()
            elif o == 'cm':
                ctm = mmul(tuple(float(x) for x in operands), ctm)
            elif o == 'w': st['lw'] = float(operands[0])
            elif o in ('G', 'RG', 'K'): st['sc'] = col(operands)
            elif o in ('g', 'rg', 'k'): st['fc'] = col(operands)
            elif o in ('SC', 'SCN'):
                nums = [x for x in operands if isinstance(x, (int, float)) or hasattr(x, '__float__') and not isinstance(x, pikepdf.Name)]
                try: st['sc'] = col(nums)
                except Exception: st['sc'] = ('pat',)
            elif o in ('sc', 'scn'):
                try: st['fc'] = col([x for x in operands if not isinstance(x, pikepdf.Name)])
                except Exception: st['fc'] = ('pat',)
                if any(isinstance(x, pikepdf.Name) for x in operands): st['fc'] = ('pat',)
            elif o == 'd': st['dash'] = 1 if len(operands[0]) else 0
            elif o == 'BDC':
                name = None
                if str(operands[0]) == '/OC' and len(operands) > 1:
                    if isinstance(operands[1], pikepdf.Name):
                        props = res.get('/Properties', {}) if res is not None else {}
                        ocg = props.get(str(operands[1]))
                        if ocg is not None:
                            name = str(ocg.get('/Name', operands[1])) if hasattr(ocg, 'get') else str(operands[1])
                    mc.append(name or str(operands[1]))
                else: mc.append(None)
                st['layer'] = next((x for x in reversed(mc) if x), None)
            elif o == 'BMC':
                mc.append(None)
            elif o == 'EMC':
                if mc: mc.pop()
                st['layer'] = next((x for x in reversed(mc) if x), None)
            elif o == 'm':
                path.append([self.P(ctm, operands[0], operands[1])]); cur = path[-1]
            elif o == 'l':
                if cur is not None: cur.append(self.P(ctm, operands[0], operands[1]))
            elif o == 'c':
                if cur is not None:
                    p0 = cur[-1]; p1 = self.P(ctm, operands[0], operands[1]); p2 = self.P(ctm, operands[2], operands[3]); p3 = self.P(ctm, operands[4], operands[5])
                    cur.extend(bez(p0, p1, p2, p3))
            elif o == 'v':
                if cur is not None:
                    p0 = cur[-1]; p2 = self.P(ctm, operands[0], operands[1]); p3 = self.P(ctm, operands[2], operands[3])
                    cur.extend(bez(p0, p0, p2, p3))
            elif o == 'y':
                if cur is not None:
                    p0 = cur[-1]; p1 = self.P(ctm, operands[0], operands[1]); p3 = self.P(ctm, operands[2], operands[3])
                    cur.extend(bez(p0, p1, p3, p3))
            elif o == 're':
                x, y, w, h = (float(v) for v in operands)
                cur = [self.P(ctm, x, y), self.P(ctm, x + w, y), self.P(ctm, x + w, y + h), self.P(ctm, x, y + h)]
                cur.append(list(cur[0])); path.append(cur)
            elif o == 'h':
                if cur is not None and len(cur) > 1: cur.append(list(cur[0]))
            elif o in PAINT:
                stroke, fill, close = PAINT[o]
                if o != 'n' and path and len(self.paths) < self.maxpaths:
                    sc = math.sqrt(abs(ctm[0] * ctm[3] - ctm[1] * ctm[2]))
                    lw = st.get('lw', 1.0) * sc * self.lscale
                    for sp in path:
                        if len(sp) < 2: continue
                        arr = np.asarray(sp, dtype=np.float32)
                        closed = bool(close) or (len(arr) > 2 and np.allclose(arr[0], arr[-1], atol=0.05))
                        self.paths.append(dict(pts=arr, closed=closed, stroke=bool(stroke), fill=bool(fill),
                                               sc=st.get('sc', (0.0,)) if stroke else None, fc=st.get('fc', (0.0,)) if fill else None,
                                               lw=round(lw, 3), layer=st.get('layer'), dash=st.get('dash', 0)))
                path = []; cur = None
            elif o == 'Do':
                xo = res.get('/XObject', {}).get(str(operands[0])) if res is not None else None
                if xo is None: continue
                sub = str(xo.get('/Subtype'))
                if sub == '/Form' and depth < 12:
                    m = tuple(float(x) for x in xo.get('/Matrix', [1, 0, 0, 1, 0, 0]))
                    fres = xo.get('/Resources', res)
                    ops2 = pikepdf.parse_content_stream(xo)
                    fl = st.get('layer')
                    oc = xo.get('/OC')
                    st2 = dict(st)
                    if oc is not None:
                        try: st2['layer'] = str(oc.get('/Name', fl))
                        except Exception: pass
                    self.run(ops2, fres, mmul(m, ctm), st2, depth + 1)
                elif sub == '/Image':
                    self.images.append(dict(ctm=ctm))
        return

    def P(self, ctm, x, y):
        x = float(x); y = float(y)
        a, b, c, d, e, f = ctm
        return [a * x + c * y + e, b * x + d * y + f]

def extract_page(pdf, pi):
    page = pdf.pages[pi]
    dm, dw, dh, R = display_matrix(page)
    w = Walker(pdf)
    w.lscale = math.sqrt(abs(dm[0] * dm[3] - dm[1] * dm[2]))
    contents = page.Contents
    ops = pikepdf.parse_content_stream(page)
    res = page.get('/Resources')
    w.run(ops, res, dm, dict(lw=1.0, sc=(0.0,), fc=(0.0,)))
    return dict(paths=w.paths, images=w.images, width=dw, height=dh, rotate=R)

if __name__ == '__main__':
    import time
    t = time.time()
    pdf = pikepdf.open(sys.argv[1])
    r = extract_page(pdf, int(sys.argv[2]))
    print('paths', len(r['paths']), 'images', len(r['images']), 'size', r['width'], r['height'], 'sec', round(time.time() - t, 1))
    lay = collections.Counter(p['layer'] for p in r['paths']); print('layers', len(lay), lay.most_common(12))
    pen = collections.Counter((p['sc'], p['fc'], p['lw'], p['stroke'], p['fill']) for p in r['paths']); print('pens', len(pen)); [print(' ', k, v) for k, v in pen.most_common(15)]
