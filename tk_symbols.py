"""Cluster per-symbol marks (trunk/center glyphs) into individual symbols and group them by shape signature."""
import numpy as np, collections
from scipy.spatial import cKDTree
from scipy.sparse import coo_matrix
from scipy.sparse.csgraph import connected_components

def cluster(paths, radius=3.5):
    if not paths: return []
    mids = np.array([(p['pts'].min(0) + p['pts'].max(0)) / 2 for p in paths])
    t = cKDTree(mids)
    pairs = t.query_pairs(radius, output_type='ndarray')
    n = len(paths)
    if len(pairs):
        g = coo_matrix((np.ones(len(pairs)), (pairs[:, 0], pairs[:, 1])), shape=(n, n))
    else:
        g = coo_matrix((n, n))
    _, lab = connected_components(g, directed=False)
    groups = collections.defaultdict(list)
    for i, l in enumerate(lab): groups[l].append(i)
    out = []
    for idx in groups.values():
        pts = np.vstack([paths[i]['pts'] for i in idx])
        lo, hi = pts.min(0), pts.max(0)
        out.append(dict(idx=idx, center=((lo + hi) / 2).tolist(), w=float(hi[0] - lo[0]), h=float(hi[1] - lo[1]),
                        n=len(idx), nfill=sum(paths[i]['fill'] for i in idx), npts=int(sum(len(paths[i]['pts']) for i in idx))))
    return out

def signature(c):
    return (c['n'], round(c['w'] / 0.5) * 0.5, round(c['h'] / 0.5) * 0.5, c['nfill'])
