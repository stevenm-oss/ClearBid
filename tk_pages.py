"""Phase 1: page reading (title, sheet number, scale, rotation, class)."""
import re, sys, json
import pdfplumber, pikepdf

SCALE_RE = [
    re.compile(r'(?:SCALE\s*[:=]?\s*)?(\d+(?:/\d+)?)\s*(?:"|”|IN\.?|INCH)?\s*=\s*(\d+(?:\.\d+)?)\s*(?:\'|’|FT\.?)\s*-?\s*(?:0\s*(?:"|”)?)?', re.I),
]
SHEET_RE = re.compile(r'\b([A-Z]{1,3})[\s.\-]?(\d{1,2}(?:\.\d{1,2})?)\b')

def parse_scale(text):
    """Return feet per paper inch (e.g. 1"=30'-0" -> 30) or None."""
    best = None
    for m in re.finditer(r'(\d+(?:/\d+)?)\s*(?:"|”|″)?\s*=\s*(\d+(?:\.\d+)?)\s*(?:\'|’|′)', text):
        a, b = m.group(1), float(m.group(2))
        a = (int(a.split('/')[0]) / int(a.split('/')[1])) if '/' in a else float(a)
        if a <= 0: continue
        v = b / a
        if 5 <= v <= 200:
            ctx = text[max(0, m.start() - 12):m.start()].upper()
            if 'SCALE' in ctx: return v
            best = best or v
    return best

CLASS_RULES = [
    ('cut sheets', r'CUT SHEET|PRODUCT DATA|SPEC SHEET'),
    ('irrigation', r'IRRIGATION (PLAN|SPEC|NOTES|LEGEND)|\bIR\s?[-.]?\d|VALVE|ROTATOR|SPRAY'),
    ('details', r'DETAILS?\b|SPECIFICATIONS|MATERIAL SCHEDULE|LH\s?\d'),
    ('hardscape', r'HARDSCAPE|PAVING|PAVERS'),
    ('landscape/planting', r'LANDSCAPE PLAN|PLANTING|PLANT LIST|OPEN SPACE PLAN|PLANT SCHEDULE'),
]

SHEET_PAT = re.compile(r'^(L[A-Z]?\s?\d{1,2}[.\-]\d{1,2}|[A-Z]{1,2}[.\-]\s?\d{1,2}(?:\.\d{1,2})?)$')

def find_sheet(pg):
    """Sheet number = big upright word matching a sheet pattern, lowest on the page (title block)."""
    words = pg.extract_words(extra_attrs=['size', 'upright'], keep_blank_chars=False)
    cand = []
    for w in words:
        if w['size'] >= 20 and w['upright']:
            t = w['text'].strip()
            m = re.search(r'(L[A-Z]\s?\d{1,2}\.\d{2}|L\.\d{1,2}|IR[.\-]\d{1,2})$', t)
            if m: cand.append((w['top'], m.group(1)))
    # two-word form like "LO" "1.01"
    for a, b in zip(words, words[1:]):
        if a['size'] >= 20 and a['upright'] and re.fullmatch(r'L[A-Z]', a['text']) and re.fullmatch(r'\d\.\d{2}', b['text']) and abs(a['top'] - b['top']) < 4:
            cand.append((a['top'], a['text'] + ' ' + b['text']))
    return max(cand)[1] if cand else None

KEYS = {
    'cut sheets': [r'PRODUCT DATA|SPEC(IFICATION)? SHEET|HAUSER|DURA BIKE|PRODUCT URL|COLOU?R OPTIONS|CUT SHEET'],
    'irrigation': [r'IRRIGATION PLAN|IRRIGATION LEGEND|IRRIGATION NOTES|IRRIGATION SPECIFICATIONS|VALVE|ROTATOR|SPRAY|BUBBLER'],
    'details': [r'\bDETAIL\b|DETAILS|SPECIFICATIONS|MATERIAL (LEGEND|SCHEDULE)|SCALE: ?(N\.T\.S|\d/\d)'],
    'hardscape': [r'HARDSCAPE|CONCRETE PAV|PAVERS|SHADE STRUCTURE|RETAINING WALL'],
    'planting': [r'PLANT (LIST|SCHEDULE)|LANDSCAPE PLAN|OPEN SPACE PLAN|PLANTING PLAN|LEGEND'],
}

def classify(text, sheet, n_images, scale):
    T = text.upper()
    sc = {k: len(re.findall(p[0], T)) for k, p in KEYS.items()}
    if sheet:
        s = sheet.upper().replace(' ', '')
        if s.startswith('LC'): return 'details (material schedule)'
        if s.startswith('LH') and n_images >= 5 and len(text) < 3500: return 'cut sheets'
        if s.startswith('LH'): return 'hardscape details'
        if s.startswith('LO'): return 'landscape/planting'
    if sc['irrigation'] >= 6 and ('IRRIGATION PLAN' in T or scale): return 'irrigation'
    if re.search(r'LANDSCAPE PLAN|PLANT LIST', T) and scale: return 'landscape/planting'
    if sc['irrigation'] >= 6: return 'irrigation (specs/details)'
    if sc['cut sheets'] >= 3 and n_images >= 3: return 'cut sheets'
    if sc['details'] >= 2: return 'details'
    return 'other'

TITLE_PAT = r'(Landscape Plan|Irrigation Plan|Landscape Specifications ?/ ?Details|Irrigation Specifications ?/ ?Details|OPEN SPACE PLAN|MATERIAL (SCHEDULE|LEGEND)|HARDSCAPE DETAILS|CUT SHEETS)'

def read_pages(path):
    out = []
    pk = pikepdf.open(path)
    with pdfplumber.open(path) as d:
        for i, pg in enumerate(d.pages):
            rot = int(pk.pages[i].get('/Rotate', 0) or 0) % 360
            text = pg.extract_text() or ''
            scale = parse_scale(text)
            sheet = find_sheet(pg)
            tm = None
            for pat in ['Irrigation (Plan|Specifications ?/ ?Details)', 'Landscape Specifications ?/ ?Details', 'OPEN SPACE PLAN', 'MATERIAL (SCHEDULE|LEGEND)', 'Landscape Plan']:
                tm = re.search(pat, text, re.I if pat in ('OPEN SPACE PLAN','MATERIAL (SCHEDULE|LEGEND)') else 0) or re.search(pat, text) 
                if tm: break
            n_paths = len(pg.curves) + len(pg.lines) + len(pg.rects)
            nimg = len(pg.images); nch = len(pg.chars)
            out.append(dict(index=i, page=i + 1, rotate=rot, width=float(pg.width), height=float(pg.height),
                            scale_ft_per_in=scale, sheet=sheet, title=tm.group(0) if tm else None,
                            text_chars=nch, n_paths=n_paths, n_images=nimg,
                            vector=n_paths > 300,
                            cls=classify(text, sheet, nimg, scale),
                            warn=None if n_paths > 300 else 'No vector data on this page (scanned image?) - text and legend only; numbers marked verify'))
            pg.flush_cache()
    return out

if __name__ == '__main__':
    print(json.dumps(read_pages(sys.argv[1]), indent=1))
