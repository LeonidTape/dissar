
"""Превращает пиксельные SVG-иконки (только прямоугольные подпути)
в C++-заголовок icons.h со списком прямоугольников.

Запуск:  python tools/svg2rects.py icons/*.svg > icons.h
"""
import re, sys, os

NUM = re.compile(r'[MmHhVvZzLl]|-?\d*\.?\d+(?:e-?\d+)?')

def subpath_rects(d):
    """Возвращает список (x, y, w, h) — bbox каждого подпути."""
    toks = NUM.findall(d)
    i = 0; cmd = None
    cx = cy = 0.0
    sx = sy = 0.0
    pts = []; subs = []
    def num():
        nonlocal i
        v = float(toks[i]); i += 1; return v
    while i < len(toks):
        t = toks[i]
        if t.isalpha():
            cmd = t; i += 1
            if cmd in 'Zz':
                if pts: subs.append(pts); pts = []
                cx, cy = sx, sy
                continue
        if cmd in 'Mm':
            x, y = num(), num()
            if cmd == 'm': x += cx; y += cy
            if pts: subs.append(pts)
            pts = []
            cx, cy = sx, sy = x, y
            pts.append((cx, cy))
            cmd = 'L' if cmd == 'M' else 'l'
        elif cmd in 'Hh':
            x = num()
            cx = x if cmd == 'H' else cx + x
            pts.append((cx, cy))
        elif cmd in 'Vv':
            y = num()
            cy = y if cmd == 'V' else cy + y
            pts.append((cx, cy))
        elif cmd in 'Ll':
            x, y = num(), num()
            if cmd == 'l': x += cx; y += cy
            cx, cy = x, y
            pts.append((cx, cy))
        else:
            raise ValueError('unsupported command ' + str(cmd))
    if pts: subs.append(pts)
    rects = []
    for p in subs:
        xs = [q[0] for q in p]; ys = [q[1] for q in p]
        rects.append((min(xs), min(ys), max(xs) - min(xs), max(ys) - min(ys)))
    return rects

def frame(outer, inner):
    """outer минус inner (вложенный прямоугольник) — 4 полосы."""
    ox, oy, ow, oh = outer; ix, iy, iw, ih = inner
    return [(ox, oy, ow, iy - oy),
            (ox, iy + ih, ow, oy + oh - (iy + ih)),
            (ox, iy, ix - ox, ih),
            (ix + iw, iy, ox + ow - (ix + iw), ih)]

def icon_rects(text):
    vb = re.search(r'viewBox="([\d. ]+)"', text).group(1).split()
    vw, vh = float(vb[2]), float(vb[3])
    out = []
    for m in re.finditer(r'<path[^>]*?/>', text, re.S):
        tag = m.group(0)
        d = re.search(r'\sd="([^"]+)"', tag).group(1)
        rects = subpath_rects(d)
        if 'evenodd' in tag and len(rects) == 2:
            out += frame(rects[0], rects[1])
        else:
            out += rects
    return vw, vh, out

def cf(v):
    """Число как C++ float-литерал: всегда с точкой, например 0.0f, 20.0f, 3.334f."""
    t = f'{v:.6g}'
    if '.' not in t and 'e' not in t:
        t += '.0'
    return t + 'f'

def main(paths):
    names = []
    print('// Сгенерировано tools/svg2rects.py из SVG-иконок. Не редактировать вручную.')
    print('#pragma once')
    print('struct IconRect { float x, y, w, h; };')
    print('struct Icon { float vw, vh; int count; const IconRect* rects; };')
    print()
    for p in paths:
        base = os.path.splitext(os.path.basename(p))[0]
        var = 'ICON_' + base.upper()
        vw, vh, rs = icon_rects(open(p, encoding='utf-8').read())
        print(f'static const IconRect {var}_R[] = {{')
        for x, y, w, h in rs:
            print(f'    {{{cf(x)}, {cf(y)}, {cf(w)}, {cf(h)}}},')
        print('};')
        print(f'static const Icon {var} = {{ {cf(vw)}, {cf(vh)}, {len(rs)}, {var}_R }};')
        print()
        names.append((base, len(rs)))
    for n, c in names:
        print(f'// {n}: {c} прямоугольников', file=sys.stderr)

if __name__ == '__main__':
    main(sys.argv[1:])
