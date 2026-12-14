"""Phase 3: area and linear measurement helpers."""
import numpy as np, cv2, collections

def shoelace(pts):
    x, y = pts[:, 0].astype(float), pts[:, 1].astype(float)
    return abs(float(np.dot(x, np.roll(y, -1)) - np.dot(y, np.roll(x, -1)))) / 2

def plen(pts):
    d = np.diff(pts, axis=0)
    return float(np.hypot(d[:, 0], d[:, 1]).sum())

def chain_loops(paths, tol=0.8):
    """Join open paths that share end points into closed loops (outlines split into segments).
    A junction is only followed when exactly one unused path continues from it."""
    segs = [p['pts'] for p in paths if not p['closed'] and len(p['pts']) >= 2 and plen(p['pts']) > 0.5]
    grid = collections.defaultdict(list)
    for i, s in enumerate(segs):
        for e, pt in ((0, s[0]), (1, s[-1])):
            grid[(int(round(float(pt[0]))), int(round(float(pt[1]))))].append((i, e, pt))
    def near(pt):
        cx, cy = int(round(float(pt[0]))), int(round(float(pt[1]))); out = []
        for dx in (-1, 0, 1):
            for dy in (-1, 0, 1):
                for i, e, q in grid.get((cx + dx, cy + dy), []):
                    if abs(q[0] - pt[0]) <= tol and abs(q[1] - pt[1]) <= tol: out.append((i, e))
        return out
    used = set(); loops = []
    for i0 in range(len(segs)):
        if i0 in used: continue
        chain = [segs[i0]]; cur = segs[i0][-1]; start = segs[i0][0]; seen = {i0}; ok = False
        for _ in range(len(segs) + 1):
            if len(chain) > 1 and abs(cur[0] - start[0]) <= tol and abs(cur[1] - start[1]) <= tol: ok = True; break
            cand = [(j, e) for j, e in near(cur) if j not in seen]
            if len(cand) != 1:
                break
            j, e = cand[0]; seen.add(j)
            sg = segs[j] if e == 0 else segs[j][::-1]
            chain.append(sg); cur = sg[-1]
        if ok:
            used |= seen
            loops.append(np.vstack([c[:-1] for c in chain] + [chain[-1][-1:]]))
    return loops

def is_rect(pts, tol=1.0):
    if len(pts) not in (4, 5): return False
    lo, hi = pts.min(0), pts.max(0)
    return bool(np.all((np.abs(pts[:, 0] - lo[0]) < tol) | (np.abs(pts[:, 0] - hi[0]) < tol)) and np.all((np.abs(pts[:, 1] - lo[1]) < tol) | (np.abs(pts[:, 1] - hi[1]) < tol)))

def exclusion_zones(paths, words, W, H):
    """Legend / notes / schedule / title-block rectangles to leave out of counts."""
    keys = ('LEGEND', 'NOTES', 'SCHEDULE', 'TABULATIONS', 'VICINITY', 'LIST')
    kw = [w for w in words if w['text'].upper().strip(':') in keys]
    rects = []
    for p in paths:
        pts = p['pts']
        if p['closed'] and is_rect(pts):
            lo, hi = pts.min(0), pts.max(0)
            a = (hi[0] - lo[0]) * (hi[1] - lo[1])
            if 20000 < a < 0.5 * W * H: rects.append((lo[0], lo[1], hi[0], hi[1]))
    zones = []
    for (x0, y0, x1, y1) in rects:
        if any(x0 - 2 <= w['x0'] <= x1 and y0 - 2 <= w['top'] <= y0 + 90 for w in kw): zones.append([x0, y0, x1, y1])
    # title block layers
    tb = [p['pts'] for p in paths if p['layer'] and ('TTLB' in p['layer'].upper() or 'TITLEBLOCK' in p['layer'].upper().replace(' ', ''))]
    if tb:
        a = np.vstack(tb); zones.append([float(a[:, 0].min()), float(a[:, 1].min()), float(a[:, 0].max()), float(a[:, 1].max())])
    return zones

def in_zones(x, y, zones):
    return any(x0 <= x <= x1 and y0 <= y <= y1 for x0, y0, x1, y1 in zones)

def closing_range(img, S, kernels_pt):
    out = {}
    for k in kernels_pt:
        kk = max(3, int(round(k * S)) | 1)
        cl = cv2.morphologyEx(img, cv2.MORPH_CLOSE, cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (kk, kk)))
        out[k] = (cl > 0)
    return out
